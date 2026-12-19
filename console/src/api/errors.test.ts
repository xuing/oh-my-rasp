import assert from "node:assert/strict";
import { test } from "node:test";
import { en } from "../i18n/en.ts";
import { zh } from "../i18n/zh.ts";
import { z } from "zod";
import { errorMessage, fieldErrorMap, isStale, refusedBeforeSending, toApiError } from "./errors.ts";
import { zCreatePolicyBody } from "./gen/zod.gen.ts";

const envelope = (error: string, message: string, fields?: unknown) => ({ error, message, ...(fields === undefined ? {} : { fields }) });

test("the server envelope becomes an ApiError with its code and fields", () => {
  const error = toApiError(400, envelope("invalid_request", "Name is required.", [{ path: "/name", code: "required", message: "is required" }]));
  assert.equal(error.status, 400);
  assert.equal(error.code, "invalid_request");
  assert.deepEqual(error.fields, [{ path: "/name", code: "required", message: "is required" }]);
});

test("a body that is not an envelope still yields a code the console can branch on", () => {
  assert.equal(toApiError(502, "<html>Bad gateway</html>").code, "unexpected_response");
  assert.equal(toApiError(0, undefined).code, "network_error");
  assert.deepEqual(toApiError(400, envelope("invalid_request", "x", [{ path: 3 }, "junk"])).fields, []);
});

test("server prose is never shown: messages come from the reader's catalog", () => {
  const error = toApiError(409, envelope("conflict", "A policy with this name already exists."));
  assert.equal(errorMessage(error, zh), zh.errors.conflict);
  assert.equal(errorMessage(toApiError(503, envelope("teapot", "English detail")), en), en.errors.server);
  assert.equal(errorMessage(new Error("boom"), en), en.errors.unexpected);
});

test("a call site's sentence replaces the generic one for its code only", () => {
  const conflict = toApiError(409, envelope("conflict", "in use"));
  assert.equal(errorMessage(conflict, en, { conflict: "Remove its assignments first." }), "Remove its assignments first.");
  assert.equal(errorMessage(toApiError(404, envelope("not_found", "gone")), en, { conflict: "x" }), en.errors.notFound);
});

test("invalid requests count the fields that need attention", () => {
  const two = toApiError(
    400,
    envelope("invalid_request", "", [
      { path: "/a", code: "required", message: "" },
      { path: "/b", code: "too_long", message: "" },
    ]),
  );
  assert.equal(errorMessage(two, en), en.errors.invalidFields(2));
});

test("field errors map JSON pointers to form names and codes to localized sentences", () => {
  const error = toApiError(
    400,
    envelope("invalid_request", "", [
      { path: "/rules/0/hook", code: "not_allowed", message: "" },
      { path: "/name", code: "brand_new_code", message: "" },
    ]),
  );
  assert.deepEqual(fieldErrorMap(error, zh), { "rules.0.hook": zh.errors.field.not_allowed, name: zh.errors.field.invalid });
});

test("only a conflict naming an expected_ token is stale", () => {
  const stale = toApiError(409, envelope("conflict", "", [{ path: "/expected_revision", code: "conflict", message: "" }]));
  const taken = toApiError(409, envelope("conflict", "", [{ path: "/name", code: "conflict", message: "" }]));
  assert.equal(isStale(stale), true);
  assert.equal(isStale(taken), false);
  assert.equal(isStale(toApiError(409, envelope("conflict", ""))), false);
  assert.equal(isStale(toApiError(400, envelope("invalid_request", "", [{ path: "/expected_revision", code: "required", message: "" }]))), false);
});

test("a request the client refuses before sending lands on its fields and never reads as a lost connection", () => {
  // The same shape the generated SDK validates before sending: { body, path, query }.
  const request = z.object({ body: zCreatePolicyBody });
  const refusal = request.safeParse({ body: { description: "x".repeat(501), note: "" } });
  assert.ok(!refusal.success);
  const error = refusedBeforeSending(refusal.error);
  assert.equal(error.code, "invalid_request");
  assert.deepEqual(fieldErrorMap(error, en), { name: en.errors.field.required, description: en.errors.field.too_long });
  assert.equal(errorMessage(error, en), en.errors.invalidFields(2));
  assert.notEqual(errorMessage(error, en), en.errors.network);
});
