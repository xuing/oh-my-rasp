package plan

import (
	"reflect"
	"unsafe"
)

// What reading a body allocates, each computed from what the decoder does
// and the sizes of the Go values it builds, none measured. They count every
// byte allocated while the body is read, the garbage of growing a buffer or
// a slice with what is kept, since garbage is held until it is collected.
// TestReadingABodyAllocatesAtMostItsCost holds the decoder to them.
const (
	// textCost is what each byte of a body can cost: the buffers it is
	// read through, of which the last is at most the body and those it
	// outgrew under half of that, and the text kept of it, a string for
	// each JSON string or the text of a number while it is parsed, each
	// rounded up to an allocation's size, at most twice its token.
	//
	// Not computed here: what the libraries that parse a string as an
	// email or a URL allocate while they do, a few times the string and
	// by the string alone. A schema must bound the length of a string it
	// has parsed (compile), the contract's longest is a URL of 2,048
	// characters, and the test reads the longest of each. A pattern is
	// matched without allocating (pattern).
	textCost = 4
	// freeValueCost is what one JSON value under an object of unnamed
	// members can cost beyond its text: its place in what holds it and
	// what it is itself. The dearest place is to be the only member of an
	// object: a map allocates its first eight slots together, each a
	// string and an interface (8*32) with their control word (8), in the
	// allocation size that holds them (288). One of more members shares
	// its slots (at most 151 bytes each in a map that has just doubled,
	// 33 bytes a slot, 7 of 8 filled at most, as much again outgrown), and
	// an item of an array costs 64 (an interface, in a slice that doubles).
	// The dearest value is an object, whose map is 48 bytes before it has
	// a member; an array is a slice header (24), a string one of 16 and a
	// number 8.
	freeValueCost = 288 + 48
	// fieldCost is what one failure costs to list: its entry in the
	// list, which doubles as it grows (under four entries for each one
	// listed) and is copied once to be sorted, each entry three strings.
	fieldCost = 5 * 48
)

// refusalCost is what reading any body can take beyond its bytes and the
// value read: the decoder, the most failures a refusal lists, the text of
// their pointers (each a string, rounded up to an allocation's size, at
// most twice its length) and the pointer of the value being read, in a
// buffer that doubles up to the longest pointer kept.
var refusalCost = allocated(int64(unsafe.Sizeof(decoder{}))) + MaxReportedFields*fieldCost + 2*MaxReportedPointerBytes + 2*MaxReportedPointerBytes

// allocated is the most an allocation of size bytes takes: the allocator
// rounds a size up to one of its size classes, at most an eighth more past
// the smallest, which are 16 bytes apart.
func allocated(size int64) int64 {
	return size + size/8 + 16
}

// Cost is the most memory reading a body of declared bytes can take (-1
// when the request does not say, which is then the body's limit): its
// bytes at textCost, the value read, and refusalCost. The value costs at
// most the largest the schema's bounds allow (structure) and at most
// perValue for each JSON value, of which a body holds at most one in two
// bytes.
func (b *Body) Cost(declared int64) int64 {
	size := b.Limits.Bytes
	if declared >= 0 && declared < size {
		size = declared
	}
	values := min(int64(b.Limits.Values), (size+1)/2)
	return textCost*size + min(b.structure, allocated(int64(b.typ.Size()))+values*b.perValue) + refusalCost
}

// structure is the most memory the largest value the node's schema allows
// can take beyond itself (typ.Size(), which its parent holds or
// allocates) and the text of its strings: an array at its maxItems, every
// member given. What the schema does not bound, an array without maxItems
// or an object of unnamed members, is bounded by values, the most JSON
// values the body holds, each at the most one can cost (perValue).
func (n *node) structure(typ reflect.Type, values int64) int64 {
	switch n.kind {
	case kindArray:
		if n.max < 0 {
			return values * n.perValue(typ)
		}
		// A slice that doubles up to its maxItems allocates, with what it
		// outgrows, under three times what its items take.
		items := int64(n.max)
		return allocated(3*items*int64(typ.Elem().Size())) + items*n.items.structure(typ.Elem(), values)
	case kindObject:
		total := int64(0)
		for _, member := range n.members {
			field := typ.Field(member.field).Type
			if field.Kind() == reflect.Pointer {
				field = field.Elem()
				total += allocated(int64(field.Size()))
			}
			total += member.node.structure(field, values)
		}
		return total
	case kindFree:
		return values * freeValueCost
	}
	return 0
}

// perValue is the most one JSON value read by the node or under it can
// allocate beyond its text: an item its share of its array, which doubles
// (under four times the item, each allocation rounded up), a member given
// through a pointer what the pointer points to, and a value under an
// object of unnamed members freeValueCost.
func (n *node) perValue(typ reflect.Type) int64 {
	switch n.kind {
	case kindArray:
		return max(allocated(4*int64(typ.Elem().Size())), n.items.perValue(typ.Elem()))
	case kindObject:
		most := int64(0)
		for _, member := range n.members {
			field := typ.Field(member.field).Type
			if field.Kind() == reflect.Pointer {
				field = field.Elem()
				most = max(most, allocated(int64(field.Size())))
			}
			most = max(most, member.node.perValue(field))
		}
		return most
	case kindFree:
		return freeValueCost
	}
	return 0
}
