import assert from "node:assert/strict";
import { test } from "node:test";
import { type CleanupChoice, cleanupRequest, complete, daysBefore, previewKey } from "./cleanup.ts";

const choice: CleanupChoice = { before: "2026-09-01", scope: "organization", applicationId: undefined, classes: ["alert_deliveries", "events"] };

test("the same choice previews and applies the same request, whatever order classes were ticked in", () => {
  assert.equal(previewKey(choice), previewKey({ ...choice, classes: ["events", "alert_deliveries"] }));
  const applied = cleanupRequest(choice, false);
  assert.deepEqual(applied.classes, ["events", "alert_deliveries"]);
  assert.equal(applied.confirmation, "DELETE");
  assert.equal(cleanupRequest(choice, true).confirmation, undefined);
});

test("changing anything after a preview changes the key", () => {
  assert.notEqual(previewKey(choice), previewKey({ ...choice, before: "2026-09-02" }));
  assert.notEqual(previewKey(choice), previewKey({ ...choice, classes: ["events"] }));
});

test("an application picked before switching back to the whole organization is not sent", () => {
  assert.equal(cleanupRequest({ ...choice, applicationId: "app-1" }, true).application_id, undefined);
  assert.equal(previewKey({ ...choice, applicationId: "app-1" }), previewKey(choice));
});

test("a choice is complete with a day, a class, and an application when scoped to one", () => {
  assert.equal(complete(choice), true);
  assert.equal(complete({ ...choice, classes: [] }), false);
  assert.equal(complete({ ...choice, scope: "application" }), false);
  assert.equal(complete({ ...choice, scope: "application", applicationId: "app-1" }), true);
});

test("days before crosses month and year ends", () => {
  assert.equal(daysBefore(new Date(2026, 0, 15), 30), "2025-12-16");
});
