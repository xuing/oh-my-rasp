import assert from "node:assert/strict";
import { test } from "node:test";
import { fitColumns, primaryWidth } from "./fit-columns.ts";

const columns = [
  { id: "environment", width: 9, rank: 2 },
  { id: "status", width: 9, rank: 1 },
  { id: "version", width: 8, rank: 3 },
  { id: "policy", width: 14, rank: 2 },
] as const;
const all = primaryWidth + 40;
const shown = (available: number) => [...fitColumns(columns, available)];

test("a table with room shows every column", () => {
  assert.deepEqual(shown(all), ["environment", "status", "version", "policy"]);
});

test("the least important column goes first, then the last of its equals", () => {
  assert.deepEqual(shown(all - 1), ["environment", "status", "policy"]);
  assert.deepEqual(shown(all - 9), ["environment", "status"]);
  assert.deepEqual(shown(primaryWidth + 9), ["status"]);
});

test("the column that names the row keeps its width before any other shows", () => {
  assert.deepEqual(shown(primaryWidth + 8), []);
});

test("a row named by a sentence keeps the room it asked for", () => {
  assert.deepEqual(
    [...fitColumns(columns, 1000, 20)],
    columns.map((column) => column.id),
  );
  const total = columns.reduce((sum, column) => sum + column.width, 0);
  assert.equal(fitColumns(columns, total + 14).size, columns.length);
  assert.ok(fitColumns(columns, total + 14, 20).size < columns.length);
});
