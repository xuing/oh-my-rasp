import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "../api/errors.ts";
import { en } from "../i18n/en.ts";
import { acknowledge, applyFieldErrors, changedFields, placeOf, rebase, reconcile, sameValue, startSync } from "./form.ts";

function form(values: object = { name: "", rules: [{ hook: "", when: [{ base: "" }] }], role: "" }) {
  const set: Record<string, string | undefined> = {};
  return { set, getValues: () => values, setError: (name: string, error: { message?: string }) => void (set[name] = error.message) };
}

const refused = (...paths: string[]) =>
  new ApiError(
    400,
    "invalid_request",
    "",
    paths.map((path) => ({ path, code: "required", message: "" })),
  );

const places = { "/name": "name", "/rules/#/hook": "rules.#.hook", "/rules/#/when/#/field": "rules.#.when.#.base", "/roles/#": "role" };

test("a listed pointer names the control that shows it, list indexes filled in", () => {
  const values = { name: "", rules: [{ hook: "", when: [{ base: "" }] }, { hook: "", when: [{ base: "" }] }, {}, { hook: "" }], role: "" };
  assert.equal(placeOf(places, "/name", values), "name");
  assert.equal(placeOf(places, "/rules/3/hook", values), "rules.3.hook");
  assert.equal(placeOf(places, "/rules/1/when/0/field", values), "rules.1.when.0.base");
  assert.equal(placeOf(places, "/roles/0", values), "role");
  assert.equal(placeOf(places, "/rules/x/hook", values), undefined, "an index is a number");
  assert.equal(placeOf(places, "/rules/01/hook", values), undefined, "written as JSON writes it");
  assert.equal(placeOf(places, "/rules/0", values), undefined);
  assert.equal(placeOf(places, "/description", values), undefined);
});

test("a pointer into a row the form does not have names no control", () => {
  const values = { name: "", rules: [{ hook: "", when: [] }], role: "" };
  assert.equal(placeOf(places, "/rules/0/hook", values), "rules.0.hook");
  assert.equal(placeOf(places, "/rules/4/hook", values), undefined);
  assert.equal(placeOf(places, "/rules/0/when/0/field", values), undefined);
});

test("each field error lands beside its control, and nothing more is said", () => {
  const target = form();
  applyFieldErrors(target, refused("/name", "/rules/0/hook"), en, places);
  assert.deepEqual(Object.keys(target.set).sort(), ["name", "rules.0.hook"]);
});

test("an error no control shows is said at the form level, even when the form has a value there", () => {
  const target = form();
  applyFieldErrors(target, refused("/name", "/rules/0/when/0/operator"), en, places);
  assert.equal(target.set.name, en.errors.field.required);
  assert.equal(target.set["root.server"], en.errors.invalidFields(2));
});

test("a refusal without fields is said at the form level, with the caller's wording when it has one", () => {
  const target = form();
  applyFieldErrors(target, new ApiError(409, "conflict", ""), en, places, { conflict: "Taken" });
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

test("a save the server's refetch undoes is shown undone: someone restored the old value meanwhile", () => {
  type Values = { name: string; description: string };
  let sync = startSync<Values>({ name: "A", description: "" }, 1, 5);
  // The operator renames A to B and saves; the save succeeds before its refetch lands.
  sync = acknowledge(sync, { name: "B" }, 6);
  const draft = { name: "B", description: "" };
  // Renders before the refetch still carry the read of time 1: nothing moves.
  assert.equal(reconcile(sync, { name: "A", description: "" }, 1, 5, draft), null);
  // The refetch answers A: another administrator restored it after the save.
  const restored = reconcile(sync, { name: "A", description: "" }, 2, 7, draft);
  assert.deepEqual(restored?.draft, { name: "A", description: "" });
  assert.deepEqual(changedFields(restored!.sync.base, restored!.draft), new Set());
});

test("a refetch that confirms the save leaves an edit typed after submitting as the only change", () => {
  type Values = { name: string; description: string };
  let sync = startSync<Values>({ name: "A", description: "" }, 1, 5);
  sync = acknowledge(sync, { name: "B" }, 6);
  const draft = { name: "B", description: "typed after submitting" };
  const confirmed = reconcile(sync, { name: "B", description: "" }, 2, 7, draft);
  assert.deepEqual(confirmed?.draft, draft);
  assert.deepEqual(changedFields(confirmed!.sync.base, confirmed!.draft), new Set(["description"]));
  // A later poll with the same answer moves nothing.
  assert.equal(reconcile(confirmed!.sync, { name: "B", description: "" }, 2, 7, draft), null);
});

test("a save is made against the revision of what the person last saw", () => {
  type Values = { name: string; description: string };
  let sync = startSync<Values>({ name: "A", description: "" }, 1, 5);
  // The save answers revision 6; until its refetch lands, the read of time 1 (revision 5) still renders.
  sync = acknowledge(sync, { name: "B" }, 6);
  assert.equal(reconcile(sync, { name: "A", description: "" }, 1, 5, { name: "B", description: "" }), null);
  assert.equal(sync.revision, 6);
  // Someone else's change lands, at revision 8: the next save is made against it.
  const moved = reconcile(sync, { name: "B", description: "theirs" }, 2, 8, { name: "B", description: "" });
  assert.equal(moved?.sync.revision, 8);
  assert.deepEqual(moved?.draft, { name: "B", description: "theirs" });
});

test("an error for a row the form no longer has is said at the form level", () => {
  const target = form({ name: "", rules: [], role: "" });
  applyFieldErrors(target, refused("/rules/0/hook"), en, places);
  assert.deepEqual(Object.keys(target.set), ["root.server"]);
});
