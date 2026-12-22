import assert from "node:assert/strict";
import { test } from "node:test";
import type { ScopeSettings } from "@/api/gen/types.gen";
import { placeOf } from "../../lib/form.ts";
import { errorPlacesFor, inheritedValues, toPatch, toState } from "./settings-model.ts";

const decision = {
  enabled: true,
  provider: "jev",
  endpoint: "https://decide.example/v1",
  model: "jev-latest",
  block_threshold: 0.85,
  log_threshold: 0.5,
  timeout_ms: 1500,
  fail_mode: "open",
  trigger_mode: "suspicious_miss",
  require_suspicious: true,
  enabled_hooks: ["sql"],
  uri_allowlist: [],
  uri_excludelist: [],
};

const settings = (overrides: Partial<ScopeSettings> = {}): ScopeSettings => ({
  application_id: "app_1",
  environment_id: "env_1",
  revision: "r7",
  hardening: {
    effective: { mode: "monitor", block_reflection_abuse: true, block_process_execution: true, outside_request: "block" },
    inherited: { mode: "monitor", block_reflection_abuse: true, block_process_execution: true, outside_request: "log" },
    own: { outside_request: "block" },
    sources: { mode: "default", block_reflection_abuse: "application", block_process_execution: "default", outside_request: "environment" },
  },
  allowlist: {
    effective: { enabled: true, entries: ["/health", "/static/*"] },
    inherited: { enabled: true, entries: ["/health", "/static/*"] },
    own: {},
    sources: { enabled: "application", entries: "application" },
  },
  decision_model: { configured: true, source: "application", value: decision, allowed_hooks: ["sql", "command"] },
  ...overrides,
});

test("an untouched form changes nothing", () => {
  assert.equal(toPatch(settings(), "environment", toState(settings(), "environment")), null);
});

test("fields are owned by the scope whose source matches", () => {
  const state = toState(settings(), "environment");
  assert.equal(state.outside_request.here, true);
  assert.equal(state.block_reflection_abuse.here, false);
  assert.equal(toState(settings(), "application").block_reflection_abuse.here, true);
});

test("setting an inherited field here sends it with the revision it was read at", () => {
  const state = toState(settings(), "environment");
  state.mode = { value: "enforce", here: true };
  assert.deepEqual(toPatch(settings(), "environment", state), { hardening: { mode: "enforce" } });
});

test("taking over an inherited value unchanged still sets it here", () => {
  const state = toState(settings(), "environment");
  state.block_process_execution = { ...state.block_process_execution, here: true };
  assert.deepEqual(toPatch(settings(), "environment", state)?.hardening, { block_process_execution: true });
});

test("a field set here that goes back to inheriting is cleared, not set", () => {
  const state = toState(settings(), "environment");
  state.outside_request = { value: "log", here: false };
  assert.deepEqual(toPatch(settings(), "environment", state), { clear: ["hardening.outside_request"] });
});

test("going back to inheriting shows what will be inherited", () => {
  assert.deepEqual(inheritedValues(settings()), {
    mode: "monitor",
    block_reflection_abuse: true,
    block_process_execution: true,
    outside_request: "log",
    allowlist_enabled: true,
    allowlist_entries: ["/health", "/static/*"],
  });
});

test("allowlist entries compare as lists", () => {
  const state = toState(settings(), "application");
  state.allowlist_entries = { value: ["/health", "/static/*"], here: true };
  assert.equal(toPatch(settings(), "application", state), null);
  state.allowlist_entries = { value: ["/health"], here: true };
  assert.deepEqual(toPatch(settings(), "application", state)?.allowlist, { entries: ["/health"] });
});

test("the decision model is set as a whole and cleared by name", () => {
  const atApp = toState(settings(), "application");
  atApp.decision = { here: true, value: { ...atApp.decision.value!, timeout_ms: 3000 } };
  assert.equal(toPatch(settings(), "application", atApp)?.decision_model?.timeout_ms, 3000);
  const inherit = toState(settings(), "application");
  inherit.decision = { ...inherit.decision, here: false };
  assert.deepEqual(toPatch(settings(), "application", inherit)?.clear, ["decision_model"]);
});

test("configuring an unconfigured model here starts from the value the server reports", () => {
  const unconfigured = settings({ decision_model: { configured: false, source: "default", value: decision, allowed_hooks: ["sql"] } });
  const state = toState(unconfigured, "environment");
  assert.equal(state.decision.here, false);
  state.decision = { here: true, value: state.decision.value };
  assert.deepEqual(toPatch(unconfigured, "environment", state)?.decision_model, decision);
});

test("server pointers land on the form field that shows them, and the rest at the form level", () => {
  const state = toState(settings(), "environment");
  state.decision = { here: true, value: state.decision.value };
  const places = errorPlacesFor(state);
  assert.equal(placeOf(places, "/hardening/mode", state), "mode.value");
  assert.equal(placeOf(places, "/allowlist/entries/3", state), "allowlist_entries.value");
  assert.equal(placeOf(places, "/decision_model/endpoint", state), "decision.value.endpoint");
  assert.equal(placeOf(places, "/decision_model/enabled_hooks/1", state), "decision.value.enabled_hooks");
  assert.equal(placeOf(places, "/decision_model", state), undefined);
  assert.equal(placeOf(places, "/clear/0", state), undefined);
  assert.equal(placeOf(places, "/expected_revision", state), undefined);
});

test("a decision model this scope inherits shows no controls, so its errors are said at the form level", () => {
  const state = toState(settings(), "environment");
  state.decision = { here: false, value: state.decision.value };
  assert.equal(placeOf(errorPlacesFor(state), "/decision_model/endpoint", state), undefined);
  assert.equal(placeOf(errorPlacesFor(state), "/hardening/mode", state), "mode.value");
});
