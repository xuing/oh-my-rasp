import assert from "node:assert/strict";
import { test } from "node:test";
import { type CleanupChoice, cleanupRequest, daysBefore, previewKey } from "./cleanup.ts";

const choice: CleanupChoice = { before: "2026-09-01", scope: "organization", applicationId: undefined, classes: ["alert_deliveries", "events"] };
const now = new Date(2026, 11, 19, 12);
const request = (picked: CleanupChoice, dryRun: boolean) => {
  const made = cleanupRequest(picked, dryRun, now);
  assert.ok(made, "the choice makes a request");
  return made;
};

test("the same choice previews and applies the same request, whatever order classes were ticked in", () => {
  assert.equal(previewKey(choice, now), previewKey({ ...choice, classes: ["events", "alert_deliveries"] }, now));
  const applied = request(choice, false);
  assert.deepEqual(applied.classes, ["events", "alert_deliveries"]);
  assert.equal(applied.confirmation, "DELETE");
  assert.equal(request(choice, true).confirmation, undefined);
});

test("changing anything after a preview changes the key", () => {
  assert.notEqual(previewKey(choice, now), previewKey({ ...choice, before: "2026-09-02" }, now));
  assert.notEqual(previewKey(choice, now), previewKey({ ...choice, classes: ["events"] }, now));
});

test("an application picked before switching back to the whole organization is not sent", () => {
  assert.equal(request({ ...choice, applicationId: "app-1" }, true).application_id, undefined);
  assert.equal(previewKey({ ...choice, applicationId: "app-1" }, now), previewKey(choice, now));
});

test("a choice makes a request only with a real day up to today, a class, and an application when scoped to one", () => {
  assert.ok(cleanupRequest(choice, true, now));
  assert.equal(cleanupRequest({ ...choice, classes: [] }, true, now), undefined);
  assert.equal(cleanupRequest({ ...choice, scope: "application" }, true, now), undefined);
  assert.ok(cleanupRequest({ ...choice, scope: "application", applicationId: "app-1" }, true, now));
  for (const before of ["", "2026-02-30", "2026-13-01", "26-09-01", "2026-12-20"]) {
    assert.equal(cleanupRequest({ ...choice, before }, true, now), undefined, before);
    assert.equal(previewKey({ ...choice, before }, now), undefined, before);
  }
  assert.ok(cleanupRequest({ ...choice, before: "2026-12-19" }, true, now), "today has begun");
});

test("days before crosses month and year ends", () => {
  assert.equal(daysBefore(new Date(2026, 0, 15), 30), "2025-12-16");
});
