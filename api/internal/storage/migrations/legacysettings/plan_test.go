package legacysettings

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations/legacysettings/v040"
)

// The legacy table stays until a later migration drops it, and API replicas
// of an older release may still read it while the upgrade rolls out. Its
// decision models lose their credentials, and a replica masks a scrubbed row
// to exactly what it masked the original to.
func TestScrubbedModelsHoldNoCredentialsAndMaskAsBefore(t *testing.T) {
	for _, endpoint := range []any{
		"https://user:S3CR3T@scorer.example:8443/v1/chat?token=S3CR3T#S3CR3T",
		"https://S3CR3T@scorer.example/v1",
		"https://a:b@c:S3CR3T@scorer.example/v1",
		" https://scorer.example/a b?S3CR3T ",
		"https://user:S3CR3T@bad host/v1",
		"http://user:S3CR3T@scorer.example/v1",
		"https://scorer.example/%ZZ?S3CR3T",
		"https://例え.example/score#S3CR3T",
		"S3CR3T",
		5.0,
		nil,
	} {
		original := map[string]any{"enabled": true, "endpoint": endpoint, "api_key": "sk-S3CR3T", "clear_api_key": false, "block_threshold": 0.85}
		text := strings.Replace(jsonText(original), `"block_threshold":0.85`, `"block_threshold":0.85000000000000000001`, 1)
		cleaned, changed := scrubbed(text)
		if !changed {
			t.Fatalf("%v: nothing scrubbed", endpoint)
		}
		if strings.Contains(cleaned, "S3CR3T") {
			t.Errorf("%v: the scrubbed model still holds a credential", endpoint)
		}
		if !strings.Contains(cleaned, `"block_threshold":0.85000000000000000001`) {
			t.Errorf("%v: the scrub changed a number's text", endpoint)
		}
		var after map[string]any
		if err := json.Unmarshal([]byte(cleaned), &after); err != nil {
			t.Fatal(err)
		}
		before := map[string]any{}
		if err := json.Unmarshal([]byte(text), &before); err != nil {
			t.Fatal(err)
		}
		if a, b := jsonText(v040.MaskDecisionModelSetting(before)), jsonText(v040.MaskDecisionModelSetting(after)); a != b {
			t.Errorf("%v: an old replica masks the scrubbed model differently\nbefore: %s\n after: %s", endpoint, redact(a), redact(b))
		}
	}
}

func TestModelsWithoutCredentialsAreNotRewritten(t *testing.T) {
	for _, text := range []string{
		`{"enabled":true,"endpoint":"https://scorer.example:8443/v1/chat"}`,
		`{"enabled":false}`,
		`null`,
		`[1,2]`,
	} {
		if _, changed := scrubbed(text); changed {
			t.Errorf("%s was rewritten", text)
		}
	}
}

func redact(s string) string { return strings.ReplaceAll(s, "S3CR3T", "<canary>") }
