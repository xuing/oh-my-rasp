import assert from "node:assert/strict";
import { test } from "node:test";
import { blankCondition, operatorOptions, withField } from "./conditions.ts";

test("a new condition starts from a value the field accepts", () => {
  assert.deepEqual(blankCondition("severity"), { field: "severity", operator: "at_least", value: "critical" });
  assert.deepEqual(blankCondition("hook"), { field: "hook", operator: "equals", value: "" });
});

test("a stored operator the field no longer offers stays selectable", () => {
  assert.deepEqual(operatorOptions({ field: "type", operator: "contains", value: "att" }).at(-1), "contains");
  assert.equal(operatorOptions({ field: "type", operator: "equals", value: "attack" }).includes("contains"), false);
});

test("switching between text fields keeps the operator and the value", () => {
  assert.deepEqual(withField({ field: "hook", operator: "starts_with", value: "sql" }, "algorithm"), {
    field: "algorithm",
    operator: "starts_with",
    value: "sql",
  });
});

test("switching to a closed-list field resets what it cannot hold", () => {
  assert.deepEqual(withField({ field: "hook", operator: "contains", value: "sql" }, "severity"), {
    field: "severity",
    operator: "at_least",
    value: "critical",
  });
});

test("switching from a closed-list field to text clears the list value", () => {
  assert.deepEqual(withField({ field: "severity", operator: "equals", value: "high" }, "hook"), { field: "hook", operator: "equals", value: "" });
});
