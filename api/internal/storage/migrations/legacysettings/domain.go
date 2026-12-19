package legacysettings

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"slices"
	"strconv"
	"strings"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations/legacysettings/v040"
)

// The input domain (slice-settings/r2/domain.md): the values a released API
// could have stored. Every release decoded a value with encoding/json into
// map[string]any and stored json.Marshal of it, so a stored value is a JSON
// object whose numbers are float64s. A decision model is also what v0.4.0's
// validator (the same from v0.2.0-alpha.2 on) made of it, so validating it
// again changes nothing.

// decode reads a stored value the way the old API did. It returns nil for a
// top-level null, and a problem when the value lies outside the domain: not a
// JSON object, or holding a number no float64 spells.
func decode(text string) (value map[string]any, problem string, err error) {
	exact := json.NewDecoder(strings.NewReader(text))
	exact.UseNumber()
	var literal any
	if err := exact.Decode(&literal); err != nil {
		return nil, "", fmt.Errorf("a legacy setting is not JSON: %w", err)
	}
	if literal == nil {
		return nil, "", nil
	}
	members, ok := literal.(map[string]any)
	if !ok {
		return nil, "not a JSON object", nil
	}
	for _, name := range sortedKeys(members) {
		if !float64Spellings(members[name]) {
			return nil, memberName(name) + " holds a number no float64 spells", nil
		}
	}
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		return nil, "", err
	}
	return value, "", nil
}

// float64Spellings reports whether every number in value is exactly the
// float64 it reads as: equal, as a decimal, to the shortest text strconv
// gives that float64. Postgres keeps a number's value, not its spelling
// (1e+21 is stored as 1000000000000000000000), so values are compared.
func float64Spellings(value any) bool {
	switch value := value.(type) {
	case json.Number:
		f, err := strconv.ParseFloat(value.String(), 64)
		if err != nil {
			return false
		}
		stored, ok := new(big.Rat).SetString(value.String())
		shortest, _ := new(big.Rat).SetString(strconv.FormatFloat(f, 'g', -1, 64))
		return ok && stored.Cmp(shortest) == 0
	case []any:
		return !slices.ContainsFunc(value, func(item any) bool { return !float64Spellings(item) })
	case map[string]any:
		for _, item := range value {
			if !float64Spellings(item) {
				return false
			}
		}
	}
	return true
}

// decisionModelProblem is why a decoded decision model lies outside the
// domain, or "" when v0.4.0 would have stored exactly it.
func decisionModelProblem(model map[string]any) string {
	normalized := cloneJSON(model)
	if err := v040.ValidateApplicationSettingValue(v040.SettingKeyDecisionModel, normalized); err != nil {
		return "v0.4.0 refuses it: " + refusal(err)
	}
	var differing []string
	others := false
	for _, name := range sortedKeys(union(model, normalized)) {
		stored, inStored := model[name]
		rewritten, inRewritten := normalized[name]
		if inStored == inRewritten && jsonText(stored) == jsonText(rewritten) {
			continue
		}
		if knownDecisionModelMembers[name] {
			differing = append(differing, name)
		} else {
			others = true
		}
	}
	if others {
		differing = append(differing, "members v0.4.0 drops")
	}
	if len(differing) == 0 {
		return ""
	}
	return "no release stored it this way; v0.4.0 rewrites " + strings.Join(differing, ", ")
}

// knownDecisionModelMembers are the member names the audit log may name: the
// thirteen of a model and the credentials older builds kept. Any other name
// was written by hand and is not repeated.
var knownDecisionModelMembers = map[string]bool{
	"enabled": true, "provider": true, "endpoint": true, "model": true, "block_threshold": true, "log_threshold": true,
	"timeout_ms": true, "fail_mode": true, "trigger_mode": true, "require_suspicious": true, "enabled_hooks": true,
	"uri_allowlist": true, "uri_excludelist": true, "api_key": true, "clear_api_key": true, "api_key_configured": true,
}

// knownMembers are the members of the hardening and allowlist settings any
// release read or seeded.
var knownMembers = map[string]bool{
	"mode": true, "block_reflection_abuse": true, "block_process_execution": true, "outside_request": true,
	"enabled": true, "entries": true,
}

func memberName(name string) string {
	if knownMembers[name] || knownDecisionModelMembers[name] {
		return name
	}
	return "a member no release wrote"
}

// refusal is the reason v0.4.0 gave, without its "invalid: " prefix and
// without any quoted value (the one message with one quotes a hook name as
// stored).
func refusal(err error) string {
	message := strings.TrimPrefix(err.Error(), v040.ErrInvalid.Error()+": ")
	message = strings.TrimPrefix(message, v040.SettingKeyDecisionModel+" ")
	if quote := strings.IndexByte(message, '"'); quote >= 0 {
		message = strings.TrimSpace(message[:quote])
	}
	return message
}

func cloneJSON(value map[string]any) map[string]any {
	var clone map[string]any
	if err := json.Unmarshal([]byte(jsonText(value)), &clone); err != nil {
		panic(fmt.Sprintf("legacysettings: %v", err))
	}
	return clone
}

// jsonText is value as encoding/json writes it, which for decoded JSON is a
// canonical form: members sorted, numbers in their shortest spelling, a
// []string written as the []any it decodes to.
func jsonText(value any) string {
	var out bytes.Buffer
	encoder := json.NewEncoder(&out)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(value); err != nil {
		panic(fmt.Sprintf("legacysettings: %v", err))
	}
	return strings.TrimSuffix(out.String(), "\n")
}

func union(a, b map[string]any) map[string]any {
	all := make(map[string]any, len(a)+len(b))
	for name := range a {
		all[name] = nil
	}
	for name := range b {
		all[name] = nil
	}
	return all
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}
