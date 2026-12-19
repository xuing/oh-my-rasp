import assert from "node:assert/strict";
import { test } from "node:test";
import { fromLocalInput, toLocalInput } from "./time-range.ts";

test("a custom bound survives the round trip through the input, to the minute", () => {
  const instant = "2026-12-19T12:34:00.000Z";
  assert.match(toLocalInput(instant), /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/);
  assert.equal(fromLocalInput(toLocalInput(instant)), instant);
  assert.equal(fromLocalInput(toLocalInput("2026-12-19T12:34:56.789Z")), instant);
});

test("an empty, incomplete or unreadable bound is no bound", () => {
  assert.equal(toLocalInput(undefined), "");
  assert.equal(toLocalInput("yesterday"), "");
  assert.equal(fromLocalInput(""), undefined);
  assert.equal(fromLocalInput("2026-13-45T99:99"), undefined);
});
