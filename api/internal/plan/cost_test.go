package plan

import (
	"bytes"
	"encoding/json"
	"errors"
	"runtime"
	"strconv"
	"strings"
	"testing"
)

// allocatedBy is the bytes run allocates, garbage included: the least of
// three runs, so what another goroutine allocates meanwhile is not counted.
func allocatedBy(run func()) int64 {
	least := int64(-1)
	for range 3 {
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		run()
		runtime.ReadMemStats(&after)
		if bytes := int64(after.TotalAlloc - before.TotalAlloc); least < 0 || bytes < least {
			least = bytes
		}
	}
	return least
}

// filled is before, then item as many times as limits and each (the JSON
// values an item holds) allow after the given values, then after.
func filled(limits Limits, given int, before string, item string, each int, after string) string {
	count := min((limits.Values-given)/each, (int(limits.Bytes)-len(before)-len(after))/(len(item)+1))
	return before + strings.Repeat(item+",", count-1) + item + after
}

// Admission charges a request what Body.Cost says reading its body can
// take, computed from the contract and the sizes of the Go values read,
// with nothing measured. This holds the computation to the runtime: no
// document, of those generated from the contract and those shaped to cost
// the most a byte and a value can, makes the decoder allocate more than
// its cost, counting every byte it allocates, kept or not.
func TestReadingABodyAllocatesAtMostItsCost(t *testing.T) {
	doc := contract(t)
	plans := compiled(t)
	check := func(name string, shape string, document []byte) {
		t.Helper()
		body := plans[name].Body
		for _, declared := range []int64{int64(len(document)), -1} {
			var err error
			measured := allocatedBy(func() {
				// As the server hands a body over: in reads of what a
				// connection's buffer holds.
				_, err = body.Decode(&pieces{text: string(document), size: 4 << 10}, declared, &Report{})
			})
			if err != nil {
				t.Errorf("%s, %s: %v", name, shape, err)
				return
			}
			cost := body.Cost(declared)
			if measured > cost {
				t.Errorf("%s, %s (%d bytes, declared %d): reading it allocated %d bytes, its cost is %d", name, shape, len(document), declared, measured, cost)
			}
			if declared >= 0 && shape != "" {
				t.Logf("%-22s %-44s %8d bytes: allocated %9d of a cost of %9d (%2d%%)", name, shape, len(document), measured, cost, 100*measured/cost)
			}
		}
	}

	for _, r := range routes(t, doc) {
		if r.body == nil {
			continue
		}
		schema := doc.Paths.Value(r.pattern).GetOperation(r.method).RequestBody.Value.Content.Get("application/json").Schema.Value
		for i, value := range corpus(t, schema) {
			document, err := json.Marshal(value)
			if err != nil {
				t.Fatal(err)
			}
			// A generated document may be more than the body takes.
			var over OverLimit
			if _, err := plans[r.name].Body.Decode(bytes.NewReader(document), -1, &Report{}); errors.As(err, &over) {
				continue
			}
			shape := ""
			if i == 2 {
				shape = "the largest its schema allows"
			}
			check(r.name, shape, document)
		}
	}

	// Text that costs the most to check: an email is quoted to be read as
	// its Go type reads it, and what is quoted longest is written as six
	// bytes a byte.
	user := corpus(t, doc.Components.Schemas["UserCreate"].Value)[1].(map[string]any)
	for shape, email := range map[string]string{
		"an email of the longest quoting":    strings.Repeat("<", 254),
		"an email of the longest address":    strings.Repeat("a", 64) + "@" + strings.Repeat("b.", 90) + "test",
		"an email of four bytes a character": strings.Repeat("\U0001F600", 254),
	} {
		user["email"] = email
		document, err := json.Marshal(user)
		if err != nil {
			t.Fatal(err)
		}
		check("CreateUser", shape, document)
	}

	// An event batch takes the most of any body, and its events carry
	// members the schema does not name: each shape below is what costs the
	// most for its bytes and values, up to the body's limits.
	limits := plans["IngestEventBatch"].Body.Limits
	chain := strings.Repeat(`{"":`, 10) + `{}` + strings.Repeat(`}`, 10)
	nine := `{"a":0,"b":0,"c":0,"d":0,"e":0,"f":0,"g":0,"h":0,"i":0}`
	for shape, document := range map[string]string{
		"empty events":                           filled(limits, 2, `{"events":[`, `{}`, 1, `]}`),
		"events of empty attributes":             filled(limits, 2, `{"events":[`, `{"attributes":{}}`, 2, `]}`),
		"events of one attribute":                filled(limits, 2, `{"events":[`, `{"attributes":{"":0}}`, 3, `]}`),
		"events of nine attributes":              filled(limits, 2, `{"events":[`, `{"attributes":`+nine+`}`, 11, `]}`),
		"an array of empty objects":              filled(limits, 5, `{"events":[{"attributes":{"a":[`, `{}`, 1, `]}}]}`),
		"an array of empty arrays":               filled(limits, 5, `{"events":[{"attributes":{"a":[`, `[]`, 1, `]}}]}`),
		"an array of objects of one member":      filled(limits, 5, `{"events":[{"attributes":{"a":[`, `{"":0}`, 2, `]}}]}`),
		"an array of objects of two members":     filled(limits, 5, `{"events":[{"attributes":{"a":[`, `{"":0,"a":0}`, 3, `]}}]}`),
		"an array of objects of nine members":    filled(limits, 5, `{"events":[{"attributes":{"a":[`, nine, 10, `]}}]}`),
		"an array of arrays of one item":         filled(limits, 5, `{"events":[{"attributes":{"a":[`, `[0]`, 2, `]}}]}`),
		"an array of only members, nested":       filled(limits, 5, `{"events":[{"attributes":{"a":[`, chain, 11, `]}}]}`),
		"an array of numbers":                    filled(limits, 5, `{"events":[{"attributes":{"a":[`, `0`, 1, `]}}]}`),
		"an array of long numbers":               filled(limits, 5, `{"events":[{"attributes":{"a":[`, `1234567890.123456789e-5`, 1, `]}}]}`),
		"an array of short strings":              filled(limits, 5, `{"events":[{"attributes":{"a":[`, `"a"`, 1, `]}}]}`),
		"an array of strings of 33 bytes":        filled(limits, 5, `{"events":[{"attributes":{"a":[`, `"`+strings.Repeat("a", 33)+`"`, 1, `]}}]}`),
		"an array of escaped strings":            filled(limits, 5, `{"events":[{"attributes":{"a":[`, `"\u00e9\n\ud83d\ude00"`, 1, `]}}]}`),
		"an object of many members":              `{"events":[{"attributes":{` + manyMembers(limits.Values-4) + `}}]}`,
		"an object of 1,000 members, many times": filled(limits, 5, `{"events":[{"attributes":{"a":[`, `{`+manyMembers(1000)+`}`, 1001, `]}}]}`),
		"one string of the whole body":           `{"events":[{"attributes":{"a":"` + strings.Repeat("a", int(limits.Bytes)-40) + `"}}]}`,
		"one string, a third of the body":        `{"events":[{"attributes":{"a":"` + strings.Repeat("a", int(limits.Bytes)/3) + `"}}]}`,
		"strings of 5,000 bytes":                 filled(limits, 5, `{"events":[{"attributes":{"a":[`, `"`+strings.Repeat("a", 5000)+`"`, 1, `]}}]}`),
		"one member name of the whole body":      `{"events":[{"attributes":{"` + strings.Repeat("a", int(limits.Bytes)-40) + `":0}}]}`,
		"members the schema does not name":       filled(limits, 2, `{"not named":[`, chain, 11, `]}`),
	} {
		check("IngestEventBatch", shape, []byte(document))
	}

	// A refusal that lists the most failures at the longest pointers.
	limits = plans["TestPolicyRule"].Body.Limits
	key := strings.Repeat("k", 150)
	var unstorable bytes.Buffer
	unstorable.WriteString(`{"event":{"attributes":{`)
	for i := range 31 {
		unstorable.WriteString(`"` + key + strconv.Itoa(i) + `":"\u0000",`)
	}
	unstorable.WriteString(`"z":["\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000","\u0000"]}}}`)
	report := &Report{}
	if _, err := plans["TestPolicyRule"].Body.Decode(bytes.NewReader(unstorable.Bytes()), -1, report); err != nil || len(fieldsOf(report)) < MaxReportedFields {
		t.Fatalf("the refusal lists %d failures (%v), not the most", len(fieldsOf(report)), err)
	}
	check("TestPolicyRule", "the most failures listed", unstorable.Bytes())
	check("TestPolicyRule", "one failure at a pointer of the body's length", []byte(`{"event":{"attributes":{"`+strings.Repeat("k", int(limits.Bytes)-60)+`":"\u0000"}}}`))
	check("TestPolicyRule", "a failure under a pointer too long to list", []byte(`{"event":{"attributes":{"`+strings.Repeat("k", int(limits.Bytes)-70)+`":[[[["\u0000"]]]]}}}`))
}

// manyMembers is count members of an object, each a number.
func manyMembers(count int) string {
	var members strings.Builder
	for i := range count {
		if i > 0 {
			members.WriteByte(',')
		}
		members.WriteString(`"` + strconv.Itoa(i) + `":0`)
	}
	return members.String()
}
