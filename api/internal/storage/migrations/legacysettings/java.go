package legacysettings

import (
	"math"
	"slices"
	"strconv"
	"strings"
)

// The Java agents' reading of the config the old API sent them
// (java-agent/agents/java21/.../policy/AgentPolicy.java, PolicyConfig.from;
// SimpleJson for the document). The API sent every value as encoding/json
// writes the float64s and strings it decoded.

// javaMode is how the Java agents read hardening.mode: enforce for a string
// equal to "enforce" ignoring case (String.equalsIgnoreCase, untrimmed),
// monitor for anything else, missing included.
func javaMode(value any) string {
	if text, ok := value.(string); ok && asciiEqualFold(text, "enforce") {
		return "enforce"
	}
	return "monitor"
}

// javaFlag is how the Java agents read a boolean member: a JSON boolean, or a
// string that reads "true" ignoring case once String.trim has removed the
// characters up to U+0020 around it. Anything else, missing included, is
// false.
func javaFlag(value any) bool {
	switch value := value.(type) {
	case bool:
		return value
	case string:
		return asciiEqualFold(strings.TrimFunc(value, func(r rune) bool { return r <= ' ' }), "true")
	}
	return false
}

// asciiEqualFold is String.equalsIgnoreCase against an ASCII word. Java
// compares UTF-16 units by their upper and lower case; the only characters
// outside ASCII that compare equal to an ASCII letter that way are U+0130 and
// U+0131 (i), U+017F (s) and U+212A (k), none of which is in "enforce" or
// "true", so comparing ASCII letters alone is exact for both words.
func asciiEqualFold(text, word string) bool {
	if len(text) != len(word) {
		return false
	}
	for i := range len(text) {
		if lower(text[i]) != lower(word[i]) {
			return false
		}
	}
	return true
}

func lower(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

// javaString is String.valueOf of a JSON value as the Java agents hold it:
// a string as it is, a number by javaNumber, a list or an object by its
// toString ("[a, 1.0]", "{k=v}", "null" for a null inside). The agents keep an
// object's members in the order the API sent them, and encoding/json sends
// them sorted by key, byte by byte.
func javaString(value any) string {
	switch value := value.(type) {
	case nil:
		return "null"
	case string:
		return value
	case bool:
		return strconv.FormatBool(value)
	case float64:
		return javaNumber(value)
	case []any:
		items := make([]string, len(value))
		for i, item := range value {
			items[i] = javaString(item)
		}
		return "[" + strings.Join(items, ", ") + "]"
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		slices.Sort(keys)
		members := make([]string, len(keys))
		for i, key := range keys {
			members[i] = key + "=" + javaString(value[key])
		}
		return "{" + strings.Join(members, ", ") + "}"
	}
	panic("legacysettings: javaString of a value encoding/json does not decode to")
}

// javaNumber is the text a Java agent held for a number the API sent as
// encoding/json writes a float64: SimpleJson reads text with no '.', 'e' or
// 'E' as a long and the rest as a double, and the agents hold both as a
// double (the ternary in readNumber promotes the long). encoding/json writes
// a whole number below 1e21 as integer text, so -0 arrived as the long 0. A
// whole number from 2^63 on did not fit a long: the agent refused the whole
// policy, and the conversion writes the double it is.
func javaNumber(f float64) string {
	if f == 0 {
		return "0.0"
	}
	return doubleToString(f)
}

// doubleToString is Double.toString as JDK 19 and later print it (JDK-4511638):
// the shortest decimal that reads back as the double, and the closest of those;
// when that has one digit, the closest of one or two digits, which differs
// from one digit only for the smallest subnormals (4.9E-324, not 5.0E-324).
// From 1e-3 up to 1e7 it is plain decimal with at least one fractional digit,
// otherwise d.dddE<n>. strconv gives the digits: its shortest formatting is
// the closest shortest decimal, and with precision 1 it is the closest
// two-digit one.
func doubleToString(f float64) string {
	if math.IsNaN(f) || math.IsInf(f, 0) {
		panic("legacysettings: doubleToString of a value JSON cannot hold")
	}
	sign := ""
	if math.Signbit(f) {
		sign, f = "-", -f
	}
	if f == 0 {
		return sign + "0.0"
	}
	digits, exponent := decimalDigits(strconv.FormatFloat(f, 'e', -1, 64))
	if len(digits) == 1 {
		two := strconv.FormatFloat(f, 'e', 1, 64)
		if back, err := strconv.ParseFloat(two, 64); err == nil && back == f {
			digits, exponent = decimalDigits(two)
		}
	}
	if -3 <= exponent && exponent < 7 {
		point := exponent + 1 // digits before the decimal point
		switch {
		case point <= 0:
			return sign + "0." + strings.Repeat("0", -point) + digits
		case point >= len(digits):
			return sign + digits + strings.Repeat("0", point-len(digits)) + ".0"
		default:
			return sign + digits[:point] + "." + digits[point:]
		}
	}
	fraction := digits[1:]
	if fraction == "" {
		fraction = "0"
	}
	return sign + digits[:1] + "." + fraction + "E" + strconv.Itoa(exponent)
}

// decimalDigits splits strconv's 'e' format ("1.2345e+06") into its digits
// without trailing zeros ("12345") and the decimal exponent of the first (6).
func decimalDigits(formatted string) (string, int) {
	mantissa, exp, _ := strings.Cut(formatted, "e")
	exponent, err := strconv.Atoi(exp)
	if err != nil {
		panic("legacysettings: unexpected strconv output " + formatted)
	}
	digits := strings.TrimRight(strings.Replace(mantissa, ".", "", 1), "0")
	if digits == "" {
		digits = "0"
	}
	return digits, exponent
}
