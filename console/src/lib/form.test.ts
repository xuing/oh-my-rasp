import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "../api/errors.ts";
import { en } from "../i18n/en.ts";
import { applyFieldErrors } from "./form.ts";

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
