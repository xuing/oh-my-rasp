import type {
  DecisionModel,
  DecisionModelInput,
  HardeningFields,
  HardeningMode,
  OutsideRequestAction,
  ScopeSettings,
  ScopeSettingsPatch,
  SettingField,
  SettingSource,
} from "@/api/gen/types.gen";
import type { ErrorPlaces } from "@/lib/form";

/** The scope a settings page edits. Its own values have this source; anything else is inherited. */
export type ScopeLevel = Exclude<SettingSource, "default">;

/** A field as the form holds it: the value shown, and whether this scope sets it (false = inherit). */
export type Own<T> = { value: T; here: boolean };

export type SettingsState<Decision> = {
  mode: Own<HardeningMode>;
  block_reflection_abuse: Own<boolean>;
  block_process_execution: Own<boolean>;
  outside_request: Own<OutsideRequestAction>;
  allowlist_enabled: Own<boolean>;
  allowlist_entries: Own<string[]>;
  decision: Own<Decision>;
};

/** What the form saves: a decision model this scope inherits carries no value of its own. */
export type SettingsChange = Omit<SettingsState<DecisionModelInput>, "decision"> & {
  decision: { here: true; value: DecisionModelInput } | { here: false };
};

const hardeningFields = ["mode", "block_reflection_abuse", "block_process_execution", "outside_request"] as const;

export function decisionInput(model: DecisionModel): DecisionModelInput {
  return {
    enabled: model.enabled,
    provider: model.provider as DecisionModelInput["provider"],
    endpoint: model.endpoint,
    model: model.model,
    block_threshold: model.block_threshold,
    log_threshold: model.log_threshold,
    timeout_ms: model.timeout_ms,
    fail_mode: model.fail_mode as DecisionModelInput["fail_mode"],
    trigger_mode: model.trigger_mode as DecisionModelInput["trigger_mode"],
    require_suspicious: model.require_suspicious,
    enabled_hooks: [...model.enabled_hooks],
    uri_allowlist: [...model.uri_allowlist],
    uri_excludelist: [...model.uri_excludelist],
  };
}

export function toState(settings: ScopeSettings, level: ScopeLevel): SettingsState<DecisionModelInput> {
  const { hardening, allowlist, decision_model: decision } = settings;
  const own = <T>(value: T, source: SettingSource): Own<T> => ({ value, here: source === level });
  return {
    mode: own(hardening.effective.mode, hardening.sources.mode),
    block_reflection_abuse: own(hardening.effective.block_reflection_abuse, hardening.sources.block_reflection_abuse),
    block_process_execution: own(hardening.effective.block_process_execution, hardening.sources.block_process_execution),
    outside_request: own(hardening.effective.outside_request, hardening.sources.outside_request),
    allowlist_enabled: own(allowlist.effective.enabled, allowlist.sources.enabled),
    allowlist_entries: own([...allowlist.effective.entries], allowlist.sources.entries),
    decision: own(decisionInput(decision.value), decision.source),
  };
}

/** What each field takes once this scope stops setting it. */
export function inheritedValues({ hardening: { inherited: hardening }, allowlist: { inherited: allowlist } }: Pick<ScopeSettings, "hardening" | "allowlist">) {
  return { ...hardening, allowlist_enabled: allowlist.enabled, allowlist_entries: allowlist.entries };
}

const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/**
 * The smallest patch that turns the stored settings into the form: fields this scope now sets and did not, or sets
 * to a new value, are sent; fields it set and now inherits are cleared. Null when nothing would change.
 */
/** What a save sends besides the revision it was made against; null when nothing changed. */
export function toPatch(settings: ScopeSettings, level: ScopeLevel, state: SettingsChange): Omit<ScopeSettingsPatch, "expected_revision"> | null {
  const before = toState(settings, level);
  const changed = <T>(next: Own<T>, previous: Own<T>) => next.here && (!previous.here || !same(next.value, previous.value));
  const cleared = <T>(next: Own<T>, previous: Own<T>) => !next.here && previous.here;
  const patch: Omit<ScopeSettingsPatch, "expected_revision"> = {};
  const clear: SettingField[] = [];

  const hardening: HardeningFields = {};
  for (const field of hardeningFields) {
    if (changed<unknown>(state[field], before[field])) Object.assign(hardening, { [field]: state[field].value });
    if (cleared<unknown>(state[field], before[field])) clear.push(`hardening.${field}`);
  }
  if (Object.keys(hardening).length) patch.hardening = hardening;

  const allowlist: NonNullable<ScopeSettingsPatch["allowlist"]> = {};
  if (changed(state.allowlist_enabled, before.allowlist_enabled)) allowlist.enabled = state.allowlist_enabled.value;
  if (cleared(state.allowlist_enabled, before.allowlist_enabled)) clear.push("allowlist.enabled");
  if (changed(state.allowlist_entries, before.allowlist_entries)) allowlist.entries = state.allowlist_entries.value;
  if (cleared(state.allowlist_entries, before.allowlist_entries)) clear.push("allowlist.entries");
  if (Object.keys(allowlist).length) patch.allowlist = allowlist;

  const decision = state.decision;
  if (decision.here && (!before.decision.here || !same(decision.value, before.decision.value))) patch.decision_model = decision.value;
  if (!decision.here && before.decision.here) clear.push("decision_model");

  if (clear.length) patch.clear = clear;
  return Object.keys(patch).length > 0 ? patch : null;
}

/**
 * Where the settings form shows each server field error: every member it edits, beside its control. Anything else (the
 * revision, a `clear` entry, a whole section) is said at the form level.
 */
const errorPlaces: ErrorPlaces = {
  "/hardening/mode": "mode.value",
  "/hardening/block_reflection_abuse": "block_reflection_abuse.value",
  "/hardening/block_process_execution": "block_process_execution.value",
  "/hardening/outside_request": "outside_request.value",
  "/allowlist/enabled": "allowlist_enabled.value",
  "/allowlist/entries": "allowlist_entries.value",
  "/allowlist/entries/#": "allowlist_entries.value",
  "/decision_model/enabled": "decision.value.enabled",
  "/decision_model/provider": "decision.value.provider",
  "/decision_model/endpoint": "decision.value.endpoint",
  "/decision_model/model": "decision.value.model",
  "/decision_model/block_threshold": "decision.value.block_threshold",
  "/decision_model/log_threshold": "decision.value.log_threshold",
  "/decision_model/timeout_ms": "decision.value.timeout_ms",
  "/decision_model/fail_mode": "decision.value.fail_mode",
  "/decision_model/trigger_mode": "decision.value.trigger_mode",
  "/decision_model/require_suspicious": "decision.value.require_suspicious",
  "/decision_model/enabled_hooks": "decision.value.enabled_hooks",
  "/decision_model/enabled_hooks/#": "decision.value.enabled_hooks",
  "/decision_model/uri_allowlist": "decision.value.uri_allowlist",
  "/decision_model/uri_allowlist/#": "decision.value.uri_allowlist",
  "/decision_model/uri_excludelist": "decision.value.uri_excludelist",
  "/decision_model/uri_excludelist/#": "decision.value.uri_excludelist",
};

/** The places among the controls the form renders now: the decision model's only while this scope sets its own. */
export const errorPlacesFor = (state: { decision: { here: boolean } }): ErrorPlaces =>
  state.decision.here ? errorPlaces : Object.fromEntries(Object.entries(errorPlaces).filter(([pointer]) => !pointer.startsWith("/decision_model/")));
