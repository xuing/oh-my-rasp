import assert from "node:assert/strict";
import { test } from "node:test";
import { byDay } from "./days.ts";

test("hours join into the reader's days, each starting with its first hour", () => {
  const hour = (at: Date, total: number, blocked: number) => ({ bucket_start: at.toISOString(), total, blocked, logged: total - blocked });
  const first = new Date(2026, 11, 21, 22);
  const midnight = new Date(2026, 11, 22, 0);
  const days = byDay([hour(first, 2, 1), hour(new Date(2026, 11, 21, 23), 3, 3), hour(midnight, 5, 0)]);
  assert.deepEqual(days, [
    { bucket_start: first.toISOString(), total: 5, blocked: 4, logged: 1 },
    { bucket_start: midnight.toISOString(), total: 5, blocked: 0, logged: 5 },
  ]);
});
