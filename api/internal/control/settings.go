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
	DecisionModel *DecisionModel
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
// their scope exists, so a revision never repeats. Name is the name of the
// application or the environment.
type StoredSettings struct {
	Name      string
	Fields    SettingsFields
	Revision  int64
	UpdatedBy *RecordedActor
	UpdatedAt time.Time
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
	// Inherited is what would be in effect if this scope set nothing: the
	// value each field takes when it is cleared here.
	Inherited EffectiveSettings
	Own       SettingsFields
	Sources   SettingsSources
	Revision  string
	UpdatedBy *RecordedActor
	UpdatedAt time.Time
	// EnvironmentsWithOwn are the environments of an application that set
	// something themselves, by name; nil for an environment's settings.
	EnvironmentsWithOwn []EnvironmentOwnSettings

	// agentModel is the decision model agents receive: the one in effect, nil
	// when no scope configures one.
	agentModel *DecisionModel
}

// EnvironmentOwnSettings names the fields one environment sets.
type EnvironmentOwnSettings struct {
	EnvironmentID string
	Fields        []string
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
	Allowlist     Allowlist      `json:"allowlist"`
	Hardening     Hardening      `json:"hardening"`
	DecisionModel *DecisionModel `json:"decision_model,omitempty"`
}

func DefaultHardening() Hardening {
	return Hardening{Mode: HardeningMonitor, BlockReflectionAbuse: true, BlockProcessExecution: true, OutsideRequest: OutsideRequestBlock}
}

// ResolveSettings computes a scope's settings from what its application and,
// for an environment, the environment store. Pass a zero environment for an
// application's own settings.
func ResolveSettings(scope SettingsScope, application StoredSettings, environment StoredSettings) ScopeSettings {
	own, inheritedFrom := application, SettingsFields{}
	revision := strconv.FormatInt(application.Revision, 10)
	if scope.EnvironmentID != "" {
		own, inheritedFrom = environment, application.Fields
		revision += "." + strconv.FormatInt(environment.Revision, 10)
	}
	view := ScopeSettings{
		Scope:     scope,
		Own:       own.Fields.clone(),
		Revision:  revision,
		UpdatedBy: clonePointer(own.UpdatedBy),
		UpdatedAt: own.UpdatedAt,
	}
	view.Effective, view.Sources = layerSettings(application.Fields, environment.Fields)
	view.Inherited, _ = layerSettings(inheritedFrom, SettingsFields{})
	if view.Sources.DecisionModel != SourceDefault {
		view.agentModel = cloneDecisionModel(&view.Effective.DecisionModel)
	}
	return view
}

// layerSettings is what an environment's fields over its application's, over
// the defaults, come to.
func layerSettings(app SettingsFields, env SettingsFields) (EffectiveSettings, SettingsSources) {
	defaults := DefaultHardening()
	var effective EffectiveSettings
	var sources SettingsSources
	effective.Hardening.Mode, sources.Mode = layered(defaults.Mode, app.Hardening.Mode, env.Hardening.Mode)
	effective.Hardening.BlockReflectionAbuse, sources.BlockReflectionAbuse = layered(defaults.BlockReflectionAbuse, app.Hardening.BlockReflectionAbuse, env.Hardening.BlockReflectionAbuse)
	effective.Hardening.BlockProcessExecution, sources.BlockProcessExecution = layered(defaults.BlockProcessExecution, app.Hardening.BlockProcessExecution, env.Hardening.BlockProcessExecution)
	effective.Hardening.OutsideRequest, sources.OutsideRequest = layered(defaults.OutsideRequest, app.Hardening.OutsideRequest, env.Hardening.OutsideRequest)
	effective.Allowlist.Enabled, sources.AllowlistEnabled = layered(false, app.Allowlist.Enabled, env.Allowlist.Enabled)
	effective.Allowlist.Entries, sources.AllowlistEntries = layered([]string{}, app.Allowlist.Entries, env.Allowlist.Entries)
	effective.DecisionModel, sources.DecisionModel = layered(DefaultDecisionModel(), app.DecisionModel, env.DecisionModel)
	return effective.clone(), sources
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
	return ApplicationConfig{Allowlist: v.Effective.Allowlist, Hardening: v.Effective.Hardening, DecisionModel: cloneDecisionModel(v.agentModel)}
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
	out.DecisionModel = cloneDecisionModel(f.DecisionModel)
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
