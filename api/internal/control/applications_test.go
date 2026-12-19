package control

import (
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestMemoryStoredEnvironmentKindsOutsideTheEnumReadAsOther(t *testing.T) {
	store := NewMemoryStore(time.Now)
	for _, stored := range []string{"custom", "Production", "qa", ""} {
		store.environments["env_default"] = Environment{ID: "env_default", ApplicationID: "app_default", Name: "production", Kind: stored}
		app, err := store.GetApplication(t.Context(), "app_default")
		if err != nil || len(app.Environments) != 1 || app.Environments[0].Kind != "other" {
			t.Fatalf("stored kind %q must read as other, got %#v (%v)", stored, app.Environments, err)
		}
		name := "renamed"
		updated, err := store.UpdateEnvironment(t.Context(), "usr_admin", "app_default", "env_default", EnvironmentPatch{Name: &name})
		if err != nil || updated.Kind != "other" {
			t.Fatalf("stored kind %q must read as other after an update, got %#v (%v)", stored, updated, err)
		}
	}
}

func TestNormalizeEnvironmentKind(t *testing.T) {
	for kind, want := range map[string]string{
		"production": "production", "staging": "staging", "test": "test", "development": "development", "other": "other",
		"custom": "other", "": "other", "Production": "other", "prod": "other",
	} {
		if got := NormalizeEnvironmentKind(kind); got != want {
			t.Errorf("kind %q reads as %q, want %q", kind, got, want)
		}
	}
}

func fieldsOf(t *testing.T, err error) []FieldError {
	t.Helper()
	var validation ValidationError
	if !errors.As(err, &validation) {
		t.Fatalf("expected a ValidationError, got %v", err)
	}
	return validation.Fields
}

func TestApplicationValidatorsReportEveryConstraintAtItsPointer(t *testing.T) {
	long := strings.Repeat("a", 81)
	env := func(name, kind string) Environment { return Environment{Name: name, Kind: kind} }
	var many []Environment
	for i := range 11 {
		many = append(many, env("env-"+string(rune('a'+i)), "test"))
	}
	for _, tc := range []struct {
		name string
		err  error
		want []FieldError
	}{
		{"valid", ValidateApplicationCreate("Payments API", "d", []Environment{env("production", "production")}), nil},
		{"valid unicode name", ValidateApplicationCreate("決済 API", "", nil), nil},
		{"empty name", ValidateApplicationCreate("", "", nil), []FieldError{{"/name", FieldRequired, "is required"}}},
		{"long name", ValidateApplicationCreate(long, "", nil), []FieldError{{"/name", FieldTooLong, "must be at most 80 characters"}}},
		{"padded name", ValidateApplicationCreate(" Payments", "", nil), []FieldError{{"/name", FieldInvalidFormat, "must not start or end with a space"}}},
		{"multiline name", ValidateApplicationCreate("Pay\nments", "", nil), []FieldError{{"/name", FieldInvalidFormat, "must be on one line"}}},
		{"null in name", ValidateApplicationCreate("Pay\x00ments", "", nil), []FieldError{{"/name", FieldInvalidFormat, "must not contain null characters"}}},
		{"long description", ValidateApplicationCreate("A", strings.Repeat("d", 501), nil), []FieldError{{"/description", FieldTooLong, "must be at most 500 characters"}}},
		{"too many environments", ValidateApplicationCreate("A", "", many), []FieldError{{"/environments", FieldTooLong, "must have at most 10 items"}}},
		{"environment members", ValidateApplicationCreate("A", "", []Environment{env("Prod", "production"), env("ok", "weird"), env("", "")}), []FieldError{
			{"/environments/0/name", FieldInvalidFormat, "must use lowercase letters, digits and hyphens, starting with a letter or digit"},
			{"/environments/1/kind", FieldInvalidFormat, "must be production, staging, test, development or other"},
			{"/environments/2/name", FieldRequired, "is required"},
			{"/environments/2/kind", FieldRequired, "is required"},
		}},
		{"empty patch", ValidateApplicationPatch(ApplicationPatch{}), []FieldError{{"", FieldRequired, "must change at least one member"}}},
		{"environment create", ValidateEnvironmentCreate(env("-x", "production")), []FieldError{{"/name", FieldInvalidFormat, "must use lowercase letters, digits and hyphens, starting with a letter or digit"}}},
		{"environment too long", ValidateEnvironmentCreate(env(strings.Repeat("a", 41), "test")), []FieldError{{"/name", FieldTooLong, "must be at most 40 characters"}}},
		{"empty environment patch", ValidateEnvironmentPatch(EnvironmentPatch{}), []FieldError{{"", FieldRequired, "must change at least one member"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.want == nil {
				if tc.err != nil {
					t.Fatalf("expected no error, got %v", tc.err)
				}
				return
			}
			if got := fieldsOf(t, tc.err); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("expected %#v, got %#v", tc.want, got)
			}
		})
	}
	err := ValidateApplicationCreate("A", "", []Environment{env("a", "test"), env("a", "test")})
	var conflict ConflictError
	if !errors.As(err, &conflict) || conflict.Field != "/environments/1/name" {
		t.Fatalf("duplicate initial environments: expected a conflict at /environments/1/name, got %v", err)
	}
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("duplicate initial environments must be a conflict, got %v", err)
	}
}

// A preview is the last 8 characters of a secret with at least 16, counted as
// code points; anything else has none.
func TestSecretPreviewNeverShowsMoreThanTheLastHalf(t *testing.T) {
	for _, tc := range []struct {
		name, secret string
		want         string
		present      bool
	}{
		{"empty", "", "", false},
		{"eight characters", "demo1234", "", false},
		{"fifteen characters", "0123456789abcde", "", false},
		{"twelve characters in twenty bytes", "密码测试abcdefgh", "", false},
		{"sixteen characters", "0123456789abcdef", "89abcdef", true},
		{"sixteen characters ending in a multibyte one", "abcdefghé1234567", "é1234567", true},
		{"a multibyte tail", "0123456789密码测试abcd", "密码测试abcd", true},
		{"thirty-two characters", "00112233445566778899aabbccddeeff", "ccddeeff", true},
		{"sixteen bytes that are not UTF-8", "0123456789abcde\xff", "", false},
		{"long and malformed", "00112233445566778899aabbccdd\xffeff", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, present := SecretPreview(tc.secret)
			if got != tc.want || present != tc.present {
				t.Errorf("SecretPreview(%q) = %q, %v; want %q, %v", tc.secret, got, present, tc.want, tc.present)
			}
		})
	}
}
