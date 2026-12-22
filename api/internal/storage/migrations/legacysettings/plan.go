package legacysettings

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/ohmyrasp/control-plane/internal/storage/migrations/legacysettings/v040"
	"github.com/ohmyrasp/control-plane/internal/storage/migrations/preflight"
)

const (
	hardeningKey     = "protection.hardening"
	allowlistKey     = "protection.allowlist"
	decisionModelKey = v040.SettingKeyDecisionModel
)

// legacyRow is a row of application_settings.
type legacyRow struct {
	applicationID string
	environmentID string // "" at the application
	key           string
	value         string // the JSONB as text
	updatedBy     string // "" once the user is gone
	email         string
	updatedAt     time.Time
	// foreign marks an environment of another application, which no release
	// wrote and no resolver read.
	foreign bool
}

type scope struct {
	applicationID string
	environmentID string
}

// protectionSettings is a protection_settings row; nil leaves a field unset
// at its scope.
type protectionSettings struct {
	scope
	hardeningMode         *string
	blockReflectionAbuse  *bool
	blockProcessExecution *bool
	outsideRequest        *string
	allowlistEnabled      *bool
	allowlistEntries      *[]string
	decisionModel         *decisionModel
	updatedBy             string
	updatedByEmail        string
	updatedAt             time.Time
}

func (p protectionSettings) empty() bool {
	return p.hardeningMode == nil && p.blockReflectionAbuse == nil && p.blockProcessExecution == nil && p.outsideRequest == nil &&
		p.allowlistEnabled == nil && p.allowlistEntries == nil && p.decisionModel == nil
}

// decisionModel is protection_settings.decision_model as the conversion writes
// it: the thirteen members every model the API stores has.
type decisionModel struct {
	Enabled           bool     `json:"enabled"`
	Provider          string   `json:"provider"`
	Endpoint          string   `json:"endpoint"`
	Model             string   `json:"model"`
	BlockThreshold    float64  `json:"block_threshold"`
	LogThreshold      float64  `json:"log_threshold"`
	TimeoutMs         int      `json:"timeout_ms"`
	FailMode          string   `json:"fail_mode"`
	TriggerMode       string   `json:"trigger_mode"`
	RequireSuspicious bool     `json:"require_suspicious"`
	EnabledHooks      []string `json:"enabled_hooks"`
	URIAllowlist      []string `json:"uri_allowlist"`
	URIExcludelist    []string `json:"uri_excludelist"`
}

// Skip is a legacy row no agent read, which the conversion leaves out, as the
// audit log names it: where it is, the legacy key, and a fixed reason.
type Skip struct {
	ApplicationID string `json:"application_id,omitempty"`
	Scope         string `json:"scope"` // application, environment or system
	EnvironmentID string `json:"environment_id"`
	Setting       string `json:"setting"`
	Reason        string `json:"reason"`
}

// scrub is a legacy decision model rewritten in place without credentials.
type scrub struct {
	row   legacyRow
	value string
}

// plan is what the conversion does with the legacy rows. A row agents read
// converts to settings that make them read the same, or is refused; a row no
// agent read is skipped.
type plan struct {
	settings []protectionSettings
	skipped  []Skip
	scrubbed []scrub
	refused  []preflight.Refusal
}

// planConversion works out what the conversion writes for the legacy rows.
// Each scope converts by the resolver of aad5950f (domain.md R2, R3): a row
// replaced the defaults, or at an environment the application's value, as a
// whole, except that an environment's hardening row without outside_request
// took the application's. The new store resolves field by field, so an
// environment row's every field becomes explicit, and an application row's
// fields that hold the default stay unset.
func planConversion(rows []legacyRow) (plan, error) {
	var out plan
	scopes := map[scope]map[string]legacyRow{}
	for _, row := range rows {
		if row.key == decisionModelKey {
			if value, ok := scrubbed(row.value); ok {
				out.scrubbed = append(out.scrubbed, scrub{row: row, value: value})
			}
		}
		switch {
		case row.foreign:
			out.skip(row, "its environment belongs to another application")
		case row.key == hardeningKey || row.key == allowlistKey || row.key == decisionModelKey:
			at := scope{row.applicationID, row.environmentID}
			if scopes[at] == nil {
				scopes[at] = map[string]legacyRow{}
			}
			scopes[at][row.key] = row
		case row.key == "alerts.delivery" || row.key == "dependency.vulnerability_policy":
			// No agent read these, and the settings no longer exist.
		default:
			out.skip(row, "no release stored or read this setting")
		}
	}
	// Applications before their environments: an environment's null decision
	// model depends on whether its application keeps one.
	order := slices.SortedFunc(maps.Keys(scopes), func(a, b scope) int {
		return cmp.Or(strings.Compare(a.applicationID, b.applicationID), strings.Compare(a.environmentID, b.environmentID))
	})
	applicationModel := map[string]bool{}
	for _, at := range order {
		converted, err := out.convert(at, scopes[at], applicationModel[at.applicationID])
		if err != nil {
			return plan{}, err
		}
		if at.environmentID == "" {
			applicationModel[at.applicationID] = converted.decisionModel != nil
		}
		if !converted.empty() {
			out.settings = append(out.settings, converted)
		}
	}
	return out, nil
}

func (p *plan) skip(row legacyRow, reason string) {
	at := "application"
	if row.environmentID != "" {
		at = "environment"
	}
	p.skipped = append(p.skipped, Skip{ApplicationID: row.applicationID, Scope: at, EnvironmentID: row.environmentID, Setting: row.key, Reason: reason})
}

// refuse records a row agents read that the conversion cannot keep as they
// read it. The problem names members but never repeats what they hold.
func (p *plan) refuse(row legacyRow, problem string) {
	subject := "setting " + row.key + " of application " + row.applicationID
	if row.environmentID != "" {
		subject = "setting " + row.key + " of environment " + row.environmentID + " (application " + row.applicationID + ")"
	}
	p.refused = append(p.refused, preflight.Refusal{
		Subject: subject,
		Problem: "agents read it, and it cannot be carried over unchanged: " + problem,
		Remedy:  "On release v0.4.0, save this setting again in the console, which stores it the way every release reads it, or delete the row; then upgrade.",
	})
}

func (p *plan) convert(at scope, rows map[string]legacyRow, applicationModel bool) (protectionSettings, error) {
	out := protectionSettings{scope: at}
	atEnvironment := at.environmentID != ""
	var used []legacyRow
	for _, key := range []string{allowlistKey, decisionModelKey, hardeningKey} {
		row, ok := rows[key]
		if !ok {
			continue
		}
		value, problem, err := decode(row.value)
		if err != nil {
			return protectionSettings{}, err
		}
		if problem == "" && key == decisionModelKey && value != nil {
			problem = decisionModelProblem(value)
		}
		if problem == "" && key == decisionModelKey && value == nil && atEnvironment && applicationModel {
			problem = "a null model hid the application's model here, which protection settings cannot express"
		}
		if problem != "" {
			p.refuse(row, problem)
			continue
		}
		if value == nil && !atEnvironment {
			continue // the same as no row: the defaults
		}
		switch key {
		case hardeningKey:
			out.setHardening(value, atEnvironment)
		case allowlistKey:
			out.setAllowlist(value, atEnvironment)
		case decisionModelKey:
			if value == nil {
				continue // no model, and the application has none either
			}
			model, err := maskedModel(value)
			if err != nil {
				return protectionSettings{}, err
			}
			out.decisionModel = &model
		}
		used = append(used, row)
	}
	if len(used) > 0 {
		// The last edit of the rows it was made from; the first key of a tie.
		latest := slices.MaxFunc(used, func(a, b legacyRow) int { return a.updatedAt.Compare(b.updatedAt) })
		out.updatedBy, out.updatedByEmail, out.updatedAt = latest.updatedBy, latest.email, latest.updatedAt
	}
	return out, nil
}

// setHardening converts a hardening value as the agents read it. A top-level
// null resolved to the defaults (valueForApplicationConfig), outside_request
// included; it reaches here only at an environment.
func (p *protectionSettings) setHardening(value map[string]any, atEnvironment bool) {
	if value == nil {
		value = v040.DefaultApplicationSettingValue(hardeningKey)
	}
	mode := javaMode(value["mode"])
	reflection := javaFlag(value["block_reflection_abuse"])
	process := javaFlag(value["block_process_execution"])
	var outside *string
	if word, present := value["outside_request"]; present {
		// Only a word the agents and the daemon read as log restricts
		// outside requests; any other value left the host's setting in force,
		// which is what block means.
		read := "block"
		if text, ok := word.(string); ok && v040.ParseOutsideRequest(text) == "log" {
			read = "log"
		}
		outside = &read
	}
	if atEnvironment {
		p.hardeningMode, p.blockReflectionAbuse, p.blockProcessExecution, p.outsideRequest = &mode, &reflection, &process, outside
		return
	}
	if mode != "monitor" {
		p.hardeningMode = &mode
	}
	if !reflection {
		p.blockReflectionAbuse = &reflection
	}
	if !process {
		p.blockProcessExecution = &process
	}
	if outside != nil && *outside != "block" {
		p.outsideRequest = outside
	}
}

// setAllowlist converts an allowlist value as the Java agents read it: each
// entry that is not null as String.valueOf of what SimpleJson made of it, and
// no entries for anything but an array.
func (p *protectionSettings) setAllowlist(value map[string]any, atEnvironment bool) {
	if value == nil {
		value = v040.DefaultApplicationSettingValue(allowlistKey)
	}
	enabled := javaFlag(value["enabled"])
	entries := []string{}
	if items, ok := value["entries"].([]any); ok {
		for _, item := range items {
			if item != nil {
				entries = append(entries, javaString(item))
			}
		}
	}
	if atEnvironment || enabled {
		p.allowlistEnabled = &enabled
	}
	if atEnvironment || len(entries) > 0 {
		p.allowlistEntries = &entries
	}
}

// maskedModel is the decision model agents received for an in-domain stored
// model: MaskDecisionModelSetting's copy, whose endpoint url.Parse re-spelled
// and stripped of userinfo, query and fragment.
func maskedModel(value map[string]any) (decisionModel, error) {
	masked := v040.MaskDecisionModelSetting(cloneJSON(value))
	delete(masked, "api_key_configured")
	decoder := json.NewDecoder(strings.NewReader(jsonText(masked)))
	decoder.DisallowUnknownFields()
	var model decisionModel
	if err := decoder.Decode(&model); err != nil {
		return decisionModel{}, fmt.Errorf("an in-domain decision model does not convert: %w", err)
	}
	return model, nil
}

// scrubbed is a legacy decision model without credentials: no api_key or
// clear_api_key, and the endpoint as MaskDecisionModelSetting handed it to
// agents. An API replica of an older release still serving agents during the
// upgrade masks the scrubbed row to what it masked before. It reports false
// when there is nothing to remove.
func scrubbed(text string) (string, bool) {
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.UseNumber() // numbers keep their exact text
	var model map[string]any
	if err := decoder.Decode(&model); err != nil || model == nil {
		return "", false
	}
	changed := false
	for _, credential := range []string{"api_key", "clear_api_key"} {
		if _, ok := model[credential]; ok {
			delete(model, credential)
			changed = true
		}
	}
	if endpoint, ok := model["endpoint"]; ok {
		if masked := v040.MaskDecisionModelSetting(map[string]any{"endpoint": endpoint})["endpoint"]; jsonText(masked) != jsonText(endpoint) {
			model["endpoint"] = masked
			changed = true
		}
	}
	return jsonText(model), changed
}
