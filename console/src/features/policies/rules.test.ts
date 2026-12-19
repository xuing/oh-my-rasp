import assert from "node:assert/strict";
import { test } from "node:test";
import type { Rule } from "@/api/gen/types.gen";
import { diffRules, fromDraft, hasChanges, normalizeRule, splitPredicateField, splitProblems, toDraft } from "./rules.ts";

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
  assert.deepEqual(diff, { added: 0, removed: 0, changed: 0, reordered: false });
  assert.equal(hasChanges(diff), false);
});

test("blank optional members and whitespace do not count as a change", () => {
  const base = [rule()];
  const edited = { ...normalizeRule(rule()), name: "  SQL injection ", description: "  ", tags: [" "], algorithm: "sql_injection " };
  assert.equal(hasChanges(diffRules(base, [edited])), false);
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
  assert.equal(diffRules(base, changed).changed, 1);
});

test("added, removed, changed and reordered rules are counted against the base version", () => {
  const base = [rule({ id: "a" }), rule({ id: "b" }), rule({ id: "c" })];
  const draft = [normalizeRule(rule({ id: "c" })), normalizeRule(rule({ id: "a", action: "log" })), normalizeRule(rule({ id: undefined, name: "New" }))];
  assert.deepEqual(diffRules(base, draft), { added: 1, removed: 1, changed: 1, reordered: true });
});

test("a duplicated rule that kept its id counts as added", () => {
  const base = [rule({ id: "a" })];
  assert.deepEqual(diffRules(base, [normalizeRule(base[0]!), normalizeRule(base[0]!)]), { added: 1, removed: 0, changed: 0, reordered: false });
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
