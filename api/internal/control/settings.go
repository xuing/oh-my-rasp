package control

import (
	"slices"
	"strconv"
	"time"
)

// Protection settings are set per application and per environment. An
// environment takes each field it does not set from its application, and an
// application each field it does not set from the defaults. Hardening and the
// allowlist layer field by field; the decision model is one field, replaced
// whole, and no scope setting it leaves each host daemon on its own
// configuration.

type SettingSource string

const (
	SourceDefault     SettingSource = "default"
	SourceApplication SettingSource = "application"
	SourceEnvironment SettingSource = "environment"
)

const (
	HardeningMonitor    = "monitor"
	HardeningEnforce    = "enforce"
	OutsideRequestBlock = "block"
	OutsideRequestLog   = "log"
	MaxAllowlistEntries = 128
	MaxAllowlistBytes   = 256
)

type Hardening struct {
	Mode                  string `json:"mode"`
	BlockReflectionAbuse  bool   `json:"block_reflection_abuse"`
	BlockProcessExecution bool   `json:"block_process_execution"`
	OutsideRequest        string `json:"outside_request"`
}

type Allowlist struct {
	Enabled bool     `json:"enabled"`
	Entries []string `json:"entries"`
}

// SettingsFields are the fields one scope sets. A nil field is not set there.
type SettingsFields struct {
	Hardening     HardeningFields
	Allowlist     AllowlistFields
	DecisionModel *DecisionModelFields
}

type HardeningFields struct {
	Mode                  *string
	BlockReflectionAbuse  *bool
	BlockProcessExecution *bool
	OutsideRequest        *string
}

type AllowlistFields struct {
	Enabled *bool
	Entries *[]string
}

// StoredSettings is what one scope stores. Revision counts its writes; a scope
// that stores nothing has revision 0, and stored rows are never removed while
// their scope exists, so a revision never repeats.
type StoredSettings struct {
	Fields    SettingsFields
	Revision  int64
	UpdatedBy *SettingsEditor
	UpdatedAt time.Time
}

// SettingsEditor is who last wrote a scope's settings, as recorded by that
// write: the user's id and the email they had then. Renaming or deleting the
// user changes nothing here.
type SettingsEditor struct {
	ID    string
	Email string
}

// SettingsScope names an application's settings, or one of its environments'
// when EnvironmentID is set.
type SettingsScope struct {
	ApplicationID string
	EnvironmentID string
}

// ScopeSettings is a scope's settings as the console shows them: the values in
// effect, the fields set at this scope, and where each effective value comes from.
type ScopeSettings struct {
	Scope     SettingsScope
	Effective EffectiveSettings
	Own       SettingsFields
	Sources   SettingsSources
	Revision  string
	UpdatedBy *SettingsEditor
	UpdatedAt time.Time

	// agentModel is the decision model members agents receive: those of the
	// scope whose model is in effect, nil when none is.
	agentModel *DecisionModelFields
}

// EffectiveSettings are the settings in effect at a scope. DecisionModel is
// the server defaults when no scope configures one (Sources.DecisionModel is
// then default).
type EffectiveSettings struct {
	Hardening     Hardening
	Allowlist     Allowlist
	DecisionModel DecisionModel
}

type SettingsSources struct {
	Mode                  SettingSource
	BlockReflectionAbuse  SettingSource
	BlockProcessExecution SettingSource
	OutsideRequest        SettingSource
	AllowlistEnabled      SettingSource
	AllowlistEntries      SettingSource
	DecisionModel         SettingSource
}

// ApplicationConfig is the configuration agents receive with their policy.
// DecisionModel is absent when no scope configures one, so each host daemon
// keeps its own.
type ApplicationConfig struct {
	Allowlist     Allowlist            `json:"allowlist"`
	Hardening     Hardening            `json:"hardening"`
	DecisionModel *DecisionModelFields `json:"decision_model,omitempty"`
}

func DefaultHardening() Hardening {
	return Hardening{Mode: HardeningMonitor, BlockReflectionAbuse: true, BlockProcessExecution: true, OutsideRequest: OutsideRequestBlock}
}

func DefaultAllowlist() Allowlist {
	return Allowlist{Entries: []string{}}
}

// ResolveSettings computes a scope's settings from what its application and,
// for an environment, the environment store. Pass a zero environment for an
// application's own settings.
func ResolveSettings(scope SettingsScope, application StoredSettings, environment StoredSettings) ScopeSettings {
	app, env := application.Fields, environment.Fields
	own := application
	revision := strconv.FormatInt(application.Revision, 10)
	if scope.EnvironmentID != "" {
		own = environment
		revision += "." + strconv.FormatInt(environment.Revision, 10)
	}
	defaults := DefaultHardening()
	var view ScopeSettings
	effective, sources := &view.Effective, &view.Sources
	effective.Hardening.Mode, sources.Mode = layered(defaults.Mode, app.Hardening.Mode, env.Hardening.Mode)
	effective.Hardening.BlockReflectionAbuse, sources.BlockReflectionAbuse = layered(defaults.BlockReflectionAbuse, app.Hardening.BlockReflectionAbuse, env.Hardening.BlockReflectionAbuse)
	effective.Hardening.BlockProcessExecution, sources.BlockProcessExecution = layered(defaults.BlockProcessExecution, app.Hardening.BlockProcessExecution, env.Hardening.BlockProcessExecution)
	effective.Hardening.OutsideRequest, sources.OutsideRequest = layered(defaults.OutsideRequest, app.Hardening.OutsideRequest, env.Hardening.OutsideRequest)
	effective.Allowlist.Enabled, sources.AllowlistEnabled = layered(false, app.Allowlist.Enabled, env.Allowlist.Enabled)
	effective.Allowlist.Entries, sources.AllowlistEntries = layered([]string{}, app.Allowlist.Entries, env.Allowlist.Entries)
	model, source := layered(DecisionModelFields{}, app.DecisionModel, env.DecisionModel)
	effective.DecisionModel, sources.DecisionModel = model.Over(DefaultDecisionModel()), source
	if source != SourceDefault {
		view.agentModel = model.clone()
	}
	view.Scope = scope
	view.Effective = view.Effective.clone()
	view.Own = own.Fields.clone()
	view.Revision = revision
	view.UpdatedBy = clonePointer(own.UpdatedBy)
	view.UpdatedAt = own.UpdatedAt
	return view
}

func layered[T any](fallback T, application *T, environment *T) (T, SettingSource) {
	switch {
	case environment != nil:
		return *environment, SourceEnvironment
	case application != nil:
		return *application, SourceApplication
	}
	return fallback, SourceDefault
}

// AgentConfig is the configuration agents of this scope receive.
func (v ScopeSettings) AgentConfig() ApplicationConfig {
	return ApplicationConfig{Allowlist: v.Effective.Allowlist, Hardening: v.Effective.Hardening, DecisionModel: v.agentModel.clone()}
}

func (f SettingsFields) clone() SettingsFields {
	out := f
	out.Hardening = HardeningFields{
		Mode:                  clonePointer(f.Hardening.Mode),
		BlockReflectionAbuse:  clonePointer(f.Hardening.BlockReflectionAbuse),
		BlockProcessExecution: clonePointer(f.Hardening.BlockProcessExecution),
		OutsideRequest:        clonePointer(f.Hardening.OutsideRequest),
	}
	out.Allowlist.Enabled = clonePointer(f.Allowlist.Enabled)
	if f.Allowlist.Entries != nil {
		entries := slices.Clone(*f.Allowlist.Entries)
		out.Allowlist.Entries = &entries
	}
	out.DecisionModel = f.DecisionModel.clone()
	return out
}

func clonePointer[T any](value *T) *T {
	if value == nil {
		return nil
	}
	copied := *value
	return &copied
}

// Clone copies the stored settings so a caller cannot change them through
// the copy.
func (s StoredSettings) Clone() StoredSettings {
	s.Fields = s.Fields.clone()
	s.UpdatedBy = clonePointer(s.UpdatedBy)
	return s
}

func (e EffectiveSettings) clone() EffectiveSettings {
	e.Allowlist.Entries = slices.Clone(e.Allowlist.Entries)
	e.DecisionModel = e.DecisionModel.clone()
	return e
}
