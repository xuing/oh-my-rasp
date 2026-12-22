import assert from "node:assert/strict";
import { test } from "node:test";
import { highestFix } from "./fixes.ts";

test("the fix to upgrade to is the highest one, compared as numbers", () => {
  assert.deepEqual(highestFix([{ fixed_version: "2.9.10" }, { fixed_version: "2.17.1" }, {}]), { version: "2.17.1", unfixed: 1 });
  assert.equal(highestFix([{}]), undefined);
});
