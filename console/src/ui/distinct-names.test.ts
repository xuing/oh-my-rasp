import assert from "node:assert/strict";
import { test } from "node:test";
import { distinctNames } from "./distinct-names.ts";

test("rows that would share a checkbox name are told apart by their place among them, and the rest keep theirs", () => {
  const rows = ["blocked at 09:00", "logged at 09:00", "blocked at 09:00", "blocked at 09:00"];
  assert.deepEqual(
    distinctNames(rows, (row) => row),
    ["blocked at 09:00 (1)", "logged at 09:00", "blocked at 09:00 (2)", "blocked at 09:00 (3)"],
  );
});
