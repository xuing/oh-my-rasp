package legacysettings

import (
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"
)

// A number is in the domain when a release could have stored it: every
// release decoded a request into float64s and stored json.Marshal of them, and
// Postgres keeps the value of what it stores. So the number of a stored text
// is in the domain exactly when the writer, run on that text, stores the same
// value.
func TestANumberIsInTheDomainWhenTheWriterStoresItsValue(t *testing.T) {
	body, err := os.ReadFile("testdata/java_double_strings.tsv")
	if err != nil {
		t.Fatal(err)
	}
	texts := []string{"1000000000000000000000", "1.50", "-0", "1e400", "-1e400", "1e-400"}
	for _, line := range strings.Split(strings.TrimRight(string(body), "\n"), "\n") {
		text, _, _ := strings.Cut(line, "\t")
		texts = append(texts, text)
	}
	in := 0
	for _, text := range texts {
		writable := false
		var decoded any
		if json.Unmarshal([]byte(text), &decoded) == nil {
			stored, err := json.Marshal(decoded)
			if err != nil {
				t.Fatal(err)
			}
			a, _ := new(big.Rat).SetString(text)
			b, _ := new(big.Rat).SetString(string(stored))
			writable = a.Cmp(b) == 0
		}
		_, problem, err := decode(`{"entries":[` + text + `]}`)
		if err != nil {
			t.Fatalf("%s: %v", text, err)
		}
		if got := problem == ""; got != writable {
			t.Errorf("%s: in the domain is %v, the writer stores its value: %v (%s)", text, got, writable, problem)
		}
		if writable {
			in++
		}
	}
	if in < 1000 || in == len(texts) {
		t.Errorf("%d of %d numbers in the domain: the file no longer tells the two apart", in, len(texts))
	}
}

// storedModel is a decision model as v0.4.0 stores one.
func storedModel() map[string]any {
	return map[string]any{
		"enabled": true, "provider": "openai_compatible", "endpoint": "https://scorer.example/score", "model": "m",
		"block_threshold": 0.85, "log_threshold": 0.5, "timeout_ms": 1500.0, "fail_mode": "closed", "trigger_mode": "both",
		"require_suspicious": false, "enabled_hooks": []any{"command", "sql"}, "uri_allowlist": []any{"/api/*"},
		"uri_excludelist": []any{},
	}
}

func TestDecisionModelsInTheDomainAreWhatV040Stores(t *testing.T) {
	for _, c := range []struct {
		name string
		set  map[string]any
		raw  string // a member written as raw JSON
		// want is "" for a model in the domain, else words its reason has.
		want string
		// secret must not appear in the reason.
		secret string
	}{
		{name: "as v0.4.0 stores it"},
		{name: "a port past 65535, which url.Parse takes", set: map[string]any{"endpoint": "https://scorer.example:65536/score"}},
		{name: "a path with a space", set: map[string]any{"endpoint": "https://scorer.example/a b"}},
		{name: "a host outside ASCII", set: map[string]any{"endpoint": "https://例え.example/score"}},
		{name: "a documentation IPv6 host", set: map[string]any{"endpoint": "https://[2001:db8::1]:8443/score"}, want: "v0.4.0 refuses it: cloud endpoint cannot target loopback, private, or link-local hosts"},
		{name: "a private IPv4 host", set: map[string]any{"endpoint": "https://10.0.0.8/score"}, want: "cannot target loopback, private, or link-local hosts"},
		{name: "a bad escape", set: map[string]any{"endpoint": "https://scorer.example/%ZZ"}, want: "v0.4.0 refuses it: cloud endpoint must be a valid https:// URL"},
		{name: "a space in the host", set: map[string]any{"endpoint": "https://bad host.example/score"}, want: "must be a valid https:// URL"},
		{name: "credentials in the endpoint", set: map[string]any{"endpoint": "https://user:S3CR3T@scorer.example/score"}, want: "cannot contain embedded credentials", secret: "S3CR3T"},
		{name: "a query", set: map[string]any{"endpoint": "https://scorer.example/score?token=S3CR3T"}, want: "query parameters or fragments", secret: "S3CR3T"},
		{name: "an API key", set: map[string]any{"api_key": "sk-legacy-S3CR3T"}, want: "upstream api_key must be configured on each host daemon", secret: "S3CR3T"},
		{name: "a provider wrapped in no-break spaces", set: map[string]any{"provider": "\u00a0jev\u00a0"}, want: "no release stored it this way; v0.4.0 rewrites provider"},
		{name: "a provider in capitals", set: map[string]any{"provider": "JEV"}, want: "rewrites provider"},
		{name: "modes in mixed case", set: map[string]any{"fail_mode": "Open", "trigger_mode": "Both"}, want: "rewrites fail_mode, trigger_mode"},
		{name: "the wildcard hook", set: map[string]any{"enabled_hooks": []any{"*"}}, want: "rewrites enabled_hooks"},
		{name: "hooks out of order", set: map[string]any{"enabled_hooks": []any{"sql", "command"}}, want: "rewrites enabled_hooks"},
		{name: "an unknown hook", set: map[string]any{"enabled_hooks": []any{"S3CR3T\"hook"}}, want: "v0.4.0 refuses it: unsupported semantic hook", secret: "S3CR3T"},
		{name: "a repeated URI pattern", set: map[string]any{"uri_allowlist": []any{"/a", "/a"}}, want: "rewrites uri_allowlist"},
		{name: "a URI pattern that trims to another", set: map[string]any{"uri_excludelist": []any{"/a", " /a"}}, want: "rewrites uri_excludelist"},
		{name: "a threshold with five places", set: map[string]any{"block_threshold": 0.85001}, want: "rewrites block_threshold"},
		{name: "a fractional timeout", set: map[string]any{"timeout_ms": 1500.5}, want: "rewrites timeout_ms"},
		{name: "a member stored as null", set: map[string]any{"model": nil}, want: "model"},
		{name: "members v0.4.0 drops", set: map[string]any{"S3CR3T_member": 1.0, "cache_ttl_secs": 5.0}, want: "rewrites members v0.4.0 drops", secret: "S3CR3T"},
		{name: "a number no float64 spells", raw: `"block_threshold":0.85000000000000000001`, want: "block_threshold holds a number no float64 spells"},
		{name: "a number past the largest double", raw: `"S3CR3T":1e400`, want: "a member no release wrote holds a number no float64 spells", secret: "S3CR3T"},
	} {
		t.Run(c.name, func(t *testing.T) {
			model := storedModel()
			for name, value := range c.set {
				model[name] = value
			}
			if name, _, ok := strings.Cut(strings.TrimPrefix(c.raw, `"`), `"`); ok {
				delete(model, name)
			}
			text := jsonText(model)
			if c.raw != "" {
				text = "{" + c.raw + "," + strings.TrimPrefix(text, "{")
			}
			value, problem, err := decode(text)
			if err != nil {
				t.Fatal(err)
			}
			if problem == "" {
				problem = decisionModelProblem(value)
			}
			switch {
			case c.want == "" && problem != "":
				t.Errorf("out of the domain (%s), expected in", problem)
			case c.want != "" && !strings.Contains(problem, c.want):
				t.Errorf("reason %q, expected one containing %q", problem, c.want)
			case c.secret != "" && strings.Contains(problem, c.secret):
				t.Errorf("the reason %q repeats what the model holds", problem)
			}
		})
	}
}

// A model with only some members was written by no release: v0.4.0 filled
// every member in. The reason names the ones it would have added.
func TestAPartialDecisionModelIsOutOfTheDomain(t *testing.T) {
	problem := decisionModelProblem(map[string]any{"enabled": true, "endpoint": "https://scorer.example/score"})
	if want := "rewrites block_threshold, enabled_hooks, fail_mode, log_threshold, model, provider, require_suspicious, timeout_ms, trigger_mode, uri_allowlist, uri_excludelist"; !strings.HasSuffix(problem, want) {
		t.Errorf("reason %q, expected it to end in %q", problem, want)
	}
}
