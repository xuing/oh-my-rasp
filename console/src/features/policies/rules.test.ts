import assert from "node:assert/strict";
import { test } from "node:test";
import type { Rule } from "@/api/gen/types.gen";
import { changedMembers, diffRules, fromDraft, hasChanges, normalizeRule, parseRules, splitPredicateField, splitProblems, toDraft } from "./rules.ts";

const rule = (overrides: Partial<Rule> = {}): Rule => ({
  id: "rul_1",
  name: "SQL injection",
  hook: "sql",
  algorithm: "sql_injection",
  action: "block",
  severity: "high",
  expression: "algorithm == sql_injection",
  tags: [],
  description: "",
  ...overrides,
});

test("a rule read from the server round-trips through the editor unchanged", () => {
  const base = [rule(), rule({ id: "rul_2", name: "Command", hook: "command", algorithm: "", severity: "" })];
  const diff = diffRules(base, fromDraft(toDraft(base)));
  assert.deepEqual(diff, { changes: [], reordered: false });
  assert.equal(hasChanges(diff), false);
});

test("an empty optional member is the same as none, and whitespace is part of what was written", () => {
  const base = [rule()];
  assert.equal(hasChanges(diffRules(base, [{ ...normalizeRule(rule()), description: "", tags: [] }])), false);
  assert.equal(hasChanges(diffRules(base, [{ ...normalizeRule(rule()), name: `${rule().name} ` }])), true);
});

test("an implicit builtin type equals an explicit one, and predicates make a rule declarative", () => {
  assert.equal(normalizeRule(rule({ type: undefined })).type, "builtin");
  assert.equal(normalizeRule(rule({ when: [{ field: "arg", op: "contains", value: "x" }] })).type, "declarative");
});

test("predicates survive normalization with their members intact", () => {
  const when = [{ field: "request.header.user-agent", op: "contains", value: "sqlmap" }];
  assert.deepEqual(normalizeRule(rule({ type: "declarative", when })).when, when);
  const base = [rule({ type: "declarative", when })];
  const changed = [{ ...normalizeRule(base[0]!), when: [{ ...when[0]!, value: "nikto" }] }];
  const [change] = diffRules(base, changed).changes;
  assert.ok(change?.kind === "changed");
  assert.deepEqual(changedMembers(change.from, change.to), ["when"]);
});

test("a rule keeps the URI it reads, and the application's URI is the same as saying nothing", () => {
  assert.equal(normalizeRule(rule({ uriSource: "container" })).uriSource, "container");
  assert.equal(hasChanges(diffRules([rule()], [rule({ uriSource: "wrapper" })])), false);
  const [change] = diffRules([rule()], [rule({ uriSource: "container" })]).changes;
  assert.ok(change?.kind === "changed");
  assert.deepEqual(changedMembers(change.from, change.to), ["uriSource"]);
});

test("added, removed, changed and reordered rules are listed against the base version", () => {
  const base = [rule({ id: "a" }), rule({ id: "b" }), rule({ id: "c" })];
  const draft = [normalizeRule(rule({ id: "c" })), normalizeRule(rule({ id: "a", action: "log" })), normalizeRule(rule({ id: undefined, name: "New" }))];
  const { changes, reordered } = diffRules(base, draft);
  assert.deepEqual(
    changes.map((change) => [change.kind, change.kind === "changed" ? changedMembers(change.from, change.to) : change.rule.name]),
    [
      ["changed", ["action"]],
      ["added", "New"],
      ["removed", "SQL injection"],
    ],
  );
  assert.equal(reordered, true);
});

test("a duplicated rule that kept its id counts as added", () => {
  const base = [rule({ id: "a" })];
  const { changes, reordered } = diffRules(base, [normalizeRule(base[0]!), normalizeRule(base[0]!)]);
  assert.deepEqual([changes.map((change) => change.kind), reordered], [["added"], false]);
});

test("server problems split into the rule they point into and the rules as a whole", () => {
  const { byRule, overall } = splitProblems({
    valid: false,
    problems: [
      { path: "/rules/3/expression", code: "invalid", message: "" },
      { path: "/rules/0/when/2/value", code: "required", message: "" },
      { path: "/rules/1", code: "invalid", message: "" },
      { path: "/rules", code: "too_long", message: "" },
    ],
  });
  assert.deepEqual(
    byRule.map(({ index, pointer }) => [index, pointer]),
    [
      [3, "/expression"],
      [0, "/when/2/value"],
      [1, ""],
    ],
  );
  assert.deepEqual(
    overall.map(({ path, code }) => [path, code]),
    [["/rules", "too_long"]],
  );
});

test("an invalid verdict with no problems is still a problem, and a valid one with none is clean", () => {
  assert.deepEqual(splitProblems({ valid: false, problems: [] }).overall.length, 1);
  assert.deepEqual(splitProblems({ valid: true, problems: [] }), { byRule: [], overall: [] });
});

test("header and param predicate fields split into the prefix and the name", () => {
  assert.deepEqual(splitPredicateField("request.header.user-agent"), { base: "request.header.", name: "user-agent" });
  assert.deepEqual(splitPredicateField("request.uri"), { base: "request.uri", name: "" });
  assert.deepEqual(splitPredicateField("payload"), { base: "other", name: "payload" });
});

const typed = (rules: unknown) => parseRules(JSON.stringify(rules));

test("JSON that would mean something else than it says is refused where it says it", () => {
  // The review's rule: a misspelled member and a built-in type with conditions.
  const sql = { name: "SQL", hook: "sql", expression: "x", type: "builtin", when: [{ field: "arg", op: "contains", value: "x" }] };
  assert.deepEqual(typed([{ ...sql, actoin: "block" }]), { error: "unknown", pointer: "/0", keys: ["actoin"] });
  assert.deepEqual(typed([{ name: "ok", hook: "sql", expression: "x" }, sql]), { error: "contradiction", pointer: "/1/when" });
  assert.deepEqual(typed([{ ...sql, type: "declarative", when: [{ field: "arg", op: "contains", value: "x", negate: true }] }]), {
    error: "unknown",
    pointer: "/0/when/0",
    keys: ["negate"],
  });
  assert.deepEqual(typed([{ ...sql, action: "drop" }]), { error: "invalid", pointer: "/0/action" });
  assert.deepEqual(typed([]), { error: "count" });
  assert.deepEqual(parseRules("[{"), { error: "syntax" });
});

test("JSON that says exactly a rule reads as that rule", () => {
  const parsed = typed([{ name: " SQL ", hook: "sql", expression: "x", type: "declarative", when: [{ field: "arg", op: "contains", value: "x" }] }]);
  assert.ok("rules" in parsed);
  assert.deepEqual(parsed.rules, [{ name: " SQL ", hook: "sql", expression: "x", type: "declarative", when: [{ field: "arg", op: "contains", value: "x" }] }]);
});
