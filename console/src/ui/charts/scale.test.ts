import assert from "node:assert/strict";
import { test } from "node:test";
import { labelIndices, niceTicks } from "./scale.ts";

test("ticks step by 1, 2 or 5 times a power of ten and cover the maximum", () => {
  assert.deepEqual(niceTicks(37), [0, 10, 20, 30, 40]);
  assert.deepEqual(niceTicks(180), [0, 50, 100, 150, 200]);
  assert.deepEqual(niceTicks(7), [0, 2, 4, 6, 8]);
  assert.deepEqual(niceTicks(1), [0, 1]);
  assert.deepEqual(niceTicks(12_400), [0, 5000, 10000, 15000]);
});

test("an empty or all-zero series still gets an axis", () => {
  assert.deepEqual(niceTicks(0), [0, 1]);
  assert.deepEqual(niceTicks(Number.NaN), [0, 1]);
});

test("counts never get fractional ticks", () => {
  assert.ok(niceTicks(3).every(Number.isInteger));
  assert.ok(niceTicks(2).every(Number.isInteger));
});

test("axis labels are evenly spaced and always include the newest slot", () => {
  assert.deepEqual(labelIndices(5, 8), [0, 1, 2, 3, 4]);
  const picked = labelIndices(24, 6);
  assert.ok(picked.length <= 6);
  assert.equal(picked.at(-1), 23);
  assert.deepEqual(picked, [3, 7, 11, 15, 19, 23]);
});
