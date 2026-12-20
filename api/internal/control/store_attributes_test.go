package control

import (
	"encoding/json"
	"math"
	"testing"
)

func TestIntAttributeKeepsLatenciesBeyond32BitsAndSaturatesAtInt(t *testing.T) {
	attributes := map[string]any{
		"large": json.Number("3000000000"),
		"high":  json.Number("9223372036854775807"),
		"low":   json.Number("-9223372036854775808"),
	}
	if got := intAttribute(attributes, "large"); int64(got) != 3_000_000_000 && math.MaxInt > math.MaxInt32 {
		t.Fatalf("large value = %d, want 3000000000", got)
	}
	if got := intAttribute(attributes, "high"); got != math.MaxInt {
		t.Fatalf("high value = %d, want %d", got, math.MaxInt)
	}
	if got := intAttribute(attributes, "low"); got != math.MinInt {
		t.Fatalf("low value = %d, want %d", got, math.MinInt)
	}
}
