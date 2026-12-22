package plan

import (
	"io"
	"reflect"
	"strconv"

	"github.com/ohmyrasp/control-plane/internal/control"
)

// decoder reads one body by its plan: once, in order, each value into the
// Go value its node binds, counted against the body's limits as it is read.
type decoder struct {
	scan   scanner
	limits Limits
	values int
	report *Report
	// path is the pointer of the value being read.
	path path
}

// Decode reads src, a body of declared bytes (-1 when it does not say), as
// exactly one JSON document within the body's limits, into a new value of
// the body's Go type, which it returns as a pointer. Every member that
// breaks the contract is added to report, and the rest of the body is still
// read; the caller refuses the request when report has failures. A body
// that is not one JSON document is Malformed, and one over a limit is
// OverLimit, as soon as either is found.
func (b *Body) Decode(src io.Reader, declared int64, report *Report) (any, error) {
	d := decoder{scan: newScanner(src, b.Limits.Bytes, declared), limits: b.Limits, report: report}
	switch _, err := d.scan.next(); err {
	case nil:
	case errEnd:
		return nil, ErrMissingBody
	default:
		return nil, err
	}
	value := reflect.New(b.typ)
	if err := d.value(b.root, value.Elem(), 0); err != nil {
		return nil, err
	}
	if err := d.scan.end(); err != nil {
		return nil, err
	}
	return value.Interface(), nil
}

// count counts a value at depth (the document's own members are at depth
// 1) against the body's limits.
func (d *decoder) count(depth int) error {
	d.values++
	switch {
	case d.values > d.limits.Values:
		return ErrTooManyValues
	case depth > d.limits.Depth:
		return ErrTooDeep
	}
	return nil
}

// refuse reports the value being read.
func (d *decoder) refuse(code string, message string) {
	if d.path.beyond > 0 {
		d.report.unlisted()
		return
	}
	d.report.add(d.path.text, code, message)
}

// value reads the next value by n into dst, a value of the Go type n binds
// or a pointer to one, which is left nil when the body gives no value.
func (d *decoder) value(n *node, dst reflect.Value, depth int) error {
	if err := d.count(depth); err != nil {
		return err
	}
	c, err := d.scan.next()
	if err != nil {
		return notJSON(err)
	}
	if c == 'n' {
		if !n.nullable {
			d.refuse(control.FieldInvalidType, notNullMessage)
		}
		return d.scan.literal("null")
	}
	if dst.Kind() == reflect.Pointer {
		dst.Set(reflect.New(dst.Type().Elem()))
		dst = dst.Elem()
	}
	switch {
	case n.kind == kindString && c == '"':
		text, storable, err := d.scan.text()
		if err != nil {
			return err
		}
		if !storable {
			d.refuse(control.FieldInvalidFormat, unstorableMessage)
		} else if code, message := n.bindText(text, dst); code != "" {
			d.refuse(code, message)
		}
		return nil
	case n.kind == kindInteger && startsNumber(c):
		text, err := d.scan.number()
		if err != nil {
			return err
		}
		switch integer, is := integerOf(text); {
		case is == notAnInteger:
			d.refuse(control.FieldInvalidType, n.wrongType)
		case is == beyondInt64 || dst.OverflowInt(integer):
			d.refuse(control.FieldOutOfRange, n.beyond)
		default:
			if code, message := n.integerOutside(integer); code != "" {
				d.refuse(code, message)
			}
			dst.SetInt(integer)
		}
		return nil
	case n.kind == kindNumber && startsNumber(c):
		text, err := d.scan.number()
		if err != nil {
			return err
		}
		number, err := strconv.ParseFloat(string(text), n.bits)
		if err != nil {
			d.refuse(control.FieldOutOfRange, n.beyond)
		} else if code, message := n.numberOutside(number); code != "" {
			d.refuse(code, message)
		}
		dst.SetFloat(number)
		return nil
	case n.kind == kindBoolean && (c == 't' || c == 'f'):
		dst.SetBool(c == 't')
		if c == 't' {
			return d.scan.literal("true")
		}
		return d.scan.literal("false")
	case n.kind == kindArray && c == '[':
		return d.array(n, dst, depth)
	case n.kind == kindObject && c == '{':
		return d.object(n, dst, depth)
	case n.kind == kindFree && c == '{':
		members, err := d.free(n, depth)
		dst.Set(reflect.ValueOf(members))
		return err
	}
	d.refuse(control.FieldInvalidType, n.wrongType)
	return d.pass(c, depth)
}

func startsNumber(c byte) bool {
	return c == '-' || c >= '0' && c <= '9'
}

// items reads the items of the array that is next, each with read.
func (d *decoder) items(read func(i int) error) error {
	return d.each(']', func(i int) error { return read(i) })
}

// members reads the members of the object that is next: read is given each
// name, which is valid until it reads on and storable as the scanner says,
// and reads the member's value.
func (d *decoder) members(read func(name []byte, storable bool) error) error {
	return d.each('}', func(int) error {
		if c, err := d.scan.next(); err != nil {
			return notJSON(err)
		} else if c != '"' {
			return ErrNotJSON
		}
		name, storable, err := d.scan.name()
		if err != nil {
			return err
		}
		return read(name, storable)
	})
}

// each reads the array or object that is next, which closes with closer:
// read reads each of its items or members, between the commas.
func (d *decoder) each(closer byte, read func(i int) error) error {
	d.scan.take()
	for i := 0; ; i++ {
		c, err := d.scan.next()
		if err != nil {
			return notJSON(err)
		}
		if c == closer && i == 0 {
			d.scan.take()
			return nil
		}
		if err := read(i); err != nil {
			return err
		}
		if c, err = d.scan.next(); err != nil {
			return notJSON(err)
		}
		d.scan.take()
		if c == closer {
			return nil
		} else if c != ',' {
			return ErrNotJSON
		}
	}
}

// object reads the object that is next into the struct dst: each member
// its schema names into its field, once, and past any other. At its end
// the members it requires and has not been given are reported.
func (d *decoder) object(n *node, dst reflect.Value, depth int) error {
	var given uint64
	count := 0
	err := d.members(func(name []byte, _ bool) error {
		count++
		named := n.members[string(name)]
		if named == nil {
			if n.closed {
				at := d.path.enterName(name)
				d.refuse(control.FieldNotAllowed, "is not allowed")
				d.path.leave(at)
			}
			return d.skip(depth + 1)
		}
		at := d.path.enter(named.token)
		defer d.path.leave(at)
		if given&named.bit != 0 {
			d.refuse(control.FieldInvalid, "is given more than once")
			return d.skip(depth + 1)
		}
		given |= named.bit
		return d.value(named.node, dst.Field(named.field), depth+1)
	})
	if err != nil {
		return err
	}
	for _, required := range n.required {
		if given&required.bit == 0 {
			at := d.path.enter(required.token)
			d.refuse(control.FieldRequired, "is required")
			d.path.leave(at)
		}
	}
	if count < n.min {
		d.refuse(control.FieldTooShort, n.tooShort)
	}
	return nil
}

// array reads the array that is next into the slice dst, which grows by
// doubling, never past the most items the schema allows. An array longer
// than that is one failure, in place of those found inside it: the rest of
// it is read past and nothing of it is kept.
func (d *decoder) array(n *node, dst reflect.Value, depth int) error {
	dst.Set(reflect.MakeSlice(dst.Type(), 0, 0))
	inside := d.report.mark()
	length, over, repeats := 0, false, false
	err := d.items(func(i int) error {
		if over = over || i == n.max; over {
			return d.skip(depth + 1)
		}
		if i == dst.Len() {
			grown := reflect.MakeSlice(dst.Type(), growTo(i, n.max), growTo(i, n.max))
			reflect.Copy(grown, dst)
			dst.Set(grown)
		}
		length = i + 1
		at := d.path.enterIndex(i)
		failures := d.report.failures
		err := d.value(n.items, dst.Index(i), depth+1)
		d.path.leave(at)
		if n.unique && !repeats && failures == d.report.failures {
			for earlier := range i {
				repeats = repeats || dst.Index(earlier).String() == dst.Index(i).String()
			}
		}
		return err
	})
	if err != nil {
		return err
	}
	dst.SetLen(length)
	switch {
	case over:
		dst.SetZero()
		d.report.withdraw(inside)
		d.refuse(control.FieldTooLong, n.tooLong)
	case length < n.min:
		d.refuse(control.FieldTooShort, n.tooShort)
	case repeats:
		d.refuse(control.FieldInvalid, "must not repeat an item")
	}
	return nil
}

// growTo is the capacity a slice of length items grows to: twice as many,
// and no more than most when the schema bounds it (most -1 when not).
func growTo(length int, most int) int {
	grown := max(1, 2*length)
	if most >= 0 {
		grown = min(grown, most)
	}
	return grown
}

// free reads the object that is next as members its schema does not name,
// each any JSON value. One with more members than the schema allows is one
// failure, as an array is.
func (d *decoder) free(n *node, depth int) (map[string]any, error) {
	object := map[string]any{}
	inside := d.report.mark()
	over := false
	err := d.members(func(name []byte, storable bool) error {
		_, twice := object[string(name)]
		if over = over || !twice && len(object) == n.max; over {
			return d.skip(depth + 1)
		}
		at := d.path.enterName(name)
		defer d.path.leave(at)
		switch {
		case !storable:
			d.refuse(control.FieldInvalidFormat, unstorableMessage)
		case twice:
			d.refuse(control.FieldInvalid, "is given more than once")
		}
		key := string(name)
		value, err := d.any(depth + 1)
		object[key] = value
		return err
	})
	switch {
	case err != nil:
		return nil, err
	case over:
		d.report.withdraw(inside)
		d.refuse(control.FieldTooLong, n.tooLong)
		return nil, nil
	case len(object) < n.min:
		d.refuse(control.FieldTooShort, n.tooShort)
	}
	return object, nil
}

// anyObject is the node of an object inside a value its schema says
// nothing of: any members, any number of them.
var anyObject = &node{kind: kindFree, max: -1}

// any reads the next value as whatever JSON it is: text a store can hold,
// a number as the float64 it is nearest, an array or an object of such
// values.
func (d *decoder) any(depth int) (any, error) {
	if err := d.count(depth); err != nil {
		return nil, err
	}
	c, err := d.scan.next()
	if err != nil {
		return nil, notJSON(err)
	}
	switch {
	case c == '"':
		text, storable, err := d.scan.text()
		if err != nil {
			return nil, err
		}
		if !storable {
			d.refuse(control.FieldInvalidFormat, unstorableMessage)
			return "", nil
		}
		return string(text), nil
	case startsNumber(c):
		text, err := d.scan.number()
		if err != nil {
			return nil, err
		}
		number, err := strconv.ParseFloat(string(text), 64)
		if err != nil {
			d.refuse(control.FieldOutOfRange, doubleMessage)
		}
		return number, nil
	case c == 't':
		return true, d.scan.literal("true")
	case c == 'f':
		return false, d.scan.literal("false")
	case c == 'n':
		return nil, d.scan.literal("null")
	case c == '{':
		return d.free(anyObject, depth)
	case c == '[':
		items := []any{}
		err := d.items(func(i int) error {
			if i == cap(items) {
				items = append(make([]any, 0, growTo(i, -1)), items...)
			}
			at := d.path.enterIndex(i)
			item, err := d.any(depth + 1)
			d.path.leave(at)
			items = append(items, item)
			return err
		})
		return items, err
	}
	return nil, ErrNotJSON
}

// skip reads the next value, which nothing binds, as JSON within the
// body's limits and keeps nothing of it.
func (d *decoder) skip(depth int) error {
	if err := d.count(depth); err != nil {
		return err
	}
	c, err := d.scan.next()
	if err != nil {
		return notJSON(err)
	}
	return d.pass(c, depth)
}

// pass reads past the value that starts with c, already counted.
func (d *decoder) pass(c byte, depth int) error {
	switch {
	case c == '"':
		_, _, err := d.scan.text()
		return err
	case startsNumber(c):
		_, err := d.scan.number()
		return err
	case c == 't':
		return d.scan.literal("true")
	case c == 'f':
		return d.scan.literal("false")
	case c == 'n':
		return d.scan.literal("null")
	case c == '[':
		return d.items(func(int) error { return d.skip(depth + 1) })
	case c == '{':
		return d.members(func([]byte, bool) error { return d.skip(depth + 1) })
	}
	return ErrNotJSON
}

// The verdicts of integerOf.
const (
	anInteger = iota
	notAnInteger
	beyondInt64
)

// integerOf is the integer the JSON number text is, when it is one an
// int64 holds, however it is written ("1.0", "10e-1"). Otherwise it says
// whether the number is not an integer or is one no int64 holds. It reads
// the text's digits and never computes a power of its exponent, so an
// exponent of a billion costs nothing.
func integerOf(text []byte) (integer int64, verdict int) {
	negative := text[0] == '-'
	if negative {
		text = text[1:]
	}
	mantissa, exponentText := text, []byte(nil)
	for i, c := range text {
		if c == 'e' || c == 'E' {
			mantissa, exponentText = text[:i], text[i+1:]
			break
		}
	}
	whole, fraction := mantissa, []byte(nil)
	for i, c := range mantissa {
		if c == '.' {
			whole, fraction = mantissa[:i], mantissa[i+1:]
			break
		}
	}
	// digit is the i-th digit of the whole and the fraction read as one
	// number, the first of them that is not 0 at first and the last at
	// last-1.
	digit := func(i int) byte {
		if i < len(whole) {
			return whole[i]
		}
		return fraction[i-len(whole)]
	}
	first, last := 0, len(whole)+len(fraction)
	for first < last && digit(first) == '0' {
		first++
	}
	for last > first && digit(last-1) == '0' {
		last--
	}
	if first == last {
		return 0, anInteger
	}
	// The number is its digits from first to last times 10^shift. The
	// mantissa moves them by fewer places than it is long, so an exponent
	// beyond that and the 19 digits of an int64 decides alone, before any
	// arithmetic can overflow.
	reach := int64(len(mantissa) + 19)
	exponent, exponentNegative := int64(0), false
	for i, c := range exponentText {
		switch {
		case i == 0 && (c == '+' || c == '-'):
			exponentNegative = c == '-'
		case exponent <= reach:
			exponent = exponent*10 + int64(c-'0')
		}
	}
	if exponentNegative {
		exponent = -exponent
	}
	switch {
	case exponent > reach:
		return 0, beyondInt64
	case exponent < -reach:
		return 0, notAnInteger
	}
	shift := int(exponent) - len(fraction) + len(whole) + len(fraction) - last
	switch {
	case shift < 0:
		return 0, notAnInteger
	case last-first+shift > 19:
		return 0, beyondInt64
	}
	var magnitude uint64
	for i := first; i < last+shift; i++ {
		next := uint64(0)
		if i < last {
			next = uint64(digit(i) - '0')
		}
		if magnitude > (1<<63-next)/10 {
			return 0, beyondInt64
		}
		magnitude = magnitude*10 + next
	}
	switch {
	case negative:
		return -int64(magnitude), anInteger
	case magnitude == 1<<63:
		return 0, beyondInt64
	}
	return int64(magnitude), anInteger
}
