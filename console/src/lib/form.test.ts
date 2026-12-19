import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "../api/errors.ts";
import { en } from "../i18n/en.ts";
import { applyFieldErrors, changedFields, rebase, sameValue } from "./form.ts";

type Values = { name: string; rules: { hook: string }[] };

function form(values: Values) {
  const set: Record<string, string | undefined> = {};
  return {
    set,
    getValues: () => values,
    setError: (name: string, error: { message?: string }) => void (set[name] = error.message),
  };
}

const refused = (...paths: string[]) =>
  new ApiError(
    400,
    "invalid_request",
    "",
    paths.map((path) => ({ path, code: "required", message: "" })),
  );

test("each field error lands on the field it names, and nothing more is said", () => {
  const target = form({ name: "", rules: [{ hook: "" }] });
  applyFieldErrors(target, refused("/name", "/rules/0/hook"), en);
  assert.deepEqual(Object.keys(target.set).sort(), ["name", "rules.0.hook"]);
});

test("an error for a member the form does not edit is said at the form level", () => {
  const target = form({ name: "x", rules: [] });
  applyFieldErrors(target, refused("/name", "/roles/0"), en);
  assert.equal(target.set.name, en.errors.field.required);
  assert.equal(target.set["root.server"], en.errors.invalidFields(2));
});

test("a refusal without fields is said at the form level, with the caller's wording when it has one", () => {
  const target = form({ name: "x", rules: [] });
  applyFieldErrors(target, new ApiError(409, "conflict", ""), en, { conflict: "Taken" });
  assert.deepEqual(target.set, { "root.server": "Taken" });
});

test("an edit sends exactly the fields whose value changed, a removed list member included", () => {
  const server = { name: "Prod alerts", enabled: true, conditions: [{ field: "hook", operator: "is", value: "sql" }], target: "https://a" };
  assert.deepEqual([...changedFields(server, { ...server, conditions: [] })], ["conditions"]);
  assert.deepEqual([...changedFields(server, { ...server, conditions: [{ field: "hook", operator: "is", value: "sql " }] })], ["conditions"]);
  assert.deepEqual([...changedFields(server, structuredClone(server))], []);
});

test("values compare by content, and a member holding undefined is the same as an absent one", () => {
  assert.ok(sameValue({ a: [1, { b: "x" }], c: undefined }, { a: [1, { b: "x" }] }));
  assert.ok(!sameValue(["a", "b"], ["b", "a"]));
  assert.ok(!sameValue({ a: [] }, { a: {} }));
  assert.ok(!sameValue({ a: null }, { a: undefined }));
  assert.ok(!sameValue({ a: 1 }, { b: 1 }));
});

type Rule = { name: string; description: string; conditions: { field: string; value: string }[] };
const high = { field: "severity", value: "high" };
const rule = (patch: Partial<Rule> = {}): Rule => ({ name: "Severe", description: "First", conditions: [high], ...patch });

test("a server change reaches the fields the operator left alone and no further", () => {
  const moved = rebase(rule(), rule({ description: "Second" }), rule({ conditions: [] }));
  assert.deepEqual(moved.draft, rule({ description: "Second", conditions: [] }), "the removed condition stays removed");
  assert.deepEqual([...moved.clashes], []);
});

test("a list replaced in the draft is kept whole when the server changes its list", () => {
  const replaced = [{ field: "hook", value: "sql" }];
  const moved = rebase(rule(), rule({ conditions: [high, { field: "type", value: "attack" }] }), rule({ conditions: replaced }));
  assert.deepEqual(moved.draft.conditions, replaced);
  assert.deepEqual([...moved.clashes], ["conditions"], "saving would overwrite the other change");
});

test("a field the draft matches is no edit, so a later change on the server reaches it", () => {
  // After a save the submitted name is the base; another administrator then renames the rule.
  const moved = rebase(rule({ name: "Renamed" }), rule({ name: "Renamed again" }), rule({ name: "Renamed", description: "Typed after" }));
  assert.equal(moved.draft.name, "Renamed again");
  assert.equal(moved.draft.description, "Typed after");
});

test("a clash lasts while its edit does, and ends when the draft agrees with the server", () => {
  const first = rebase(rule(), rule({ name: "Theirs" }), rule({ name: "Mine" }));
  assert.deepEqual([...first.clashes], ["name"]);
  const unrelated = rebase(rule({ name: "Theirs" }), rule({ name: "Theirs", description: "Second" }), first.draft, first.clashes);
  assert.deepEqual([...unrelated.clashes], ["name"], "a later change elsewhere does not clear it");
  const agreed = rebase(rule({ name: "Theirs", description: "Second" }), rule({ name: "Mine", description: "Second" }), unrelated.draft, unrelated.clashes);
  assert.deepEqual([...agreed.clashes], []);
});
