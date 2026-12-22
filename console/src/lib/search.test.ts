import assert from "node:assert/strict";
import { test } from "node:test";
import { instancesSearch } from "../features/instances/search.ts";
import { softwareSearch } from "../features/software/search.ts";
import { eventFilters, threatsSearch } from "../features/threats/search.ts";
import { startsWords } from "./search.ts";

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

test("custom bounds are the window only while the range says custom, and an unreadable one is no bound", () => {
  const scope = { applicationId: "app_1", environmentId: undefined };
  const custom = threatsSearch.parse({ range: "custom", from: "2026-12-01T00:00:00Z", to: "not a time", agent: "agt_1" });
  assert.equal(custom.to, undefined);
  const filters = eventFilters(custom, scope, "2026-12-18T00:00:00.000Z");
  assert.equal(filters.from, "2026-12-01T00:00:00Z");
  assert.equal(filters.to, undefined);
  assert.equal(filters.agent_id, "agt_1");

  const preset = threatsSearch.parse({ range: "7d", from: "2026-12-01T00:00:00Z", to: "2026-12-02T00:00:00Z" });
  const anchored = eventFilters(preset, scope, "2026-12-12T00:00:00.000Z");
  assert.equal(anchored.from, "2026-12-12T00:00:00.000Z");
  assert.equal(anchored.to, undefined);
});

test("the command menu matches where words start, and anywhere in text without spaces", () => {
  assert.equal(startsWords("Settings payments-api", "se pay"), true);
  assert.equal(startsWords("Instances payments-users", "se"), false);
  assert.equal(startsWords("app_98f3 (staging)", "(sta"), true);
  assert.equal(startsWords("安全策略", "策略"), true);
  assert.equal(startsWords("Threats", ""), true);
});
