import assert from "node:assert/strict";
import { test } from "node:test";
import { instancesSearch } from "../features/instances/search.ts";
import { softwareSearch } from "../features/software/search.ts";
import { threatsSearch } from "../features/threats/search.ts";

test("a filter repeated in the URL selects it once instead of exceeding the API's list size", () => {
  assert.deepEqual(threatsSearch.parse({ action: ["blocked", "blocked", "blocked", "blocked"] }).action, ["blocked"]);
  assert.deepEqual(instancesSearch.parse({ version: ["outdated", "outdated"] }).version, ["outdated"]);
});

test("a filter the API would refuse is dropped from the URL, the others kept", () => {
  const search = softwareSearch.parse({ ecosystem: "x".repeat(51), q: "log4j" });
  assert.equal(search.ecosystem, undefined);
  assert.equal(search.q, "log4j");
  assert.equal(threatsSearch.parse({ action: ["blocked", "exploded"] }).action, undefined);
  assert.equal(threatsSearch.parse({ q: "y".repeat(201) }).q, undefined);
});
