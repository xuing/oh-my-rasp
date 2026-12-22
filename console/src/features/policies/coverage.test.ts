import assert from "node:assert/strict";
import { test } from "node:test";
import type { PolicyAssignment, PolicyCoverage } from "@/api/gen/types.gen";
import { policiesOf, runningUnder, together } from "./coverage.ts";

const ref = (version: number) => ({ policy_id: "pol_a", policy_name: "Card data", version });
const assignment = (version: number): PolicyAssignment => ({ id: "a", scope: { kind: "application" }, target: ref(version), created_at: "" });
const environment = (over: Partial<PolicyCoverage>): PolicyCoverage => ({
  application_id: "app",
  environment_id: "env",
  agents: 0,
  running: [],
  reporting_only: 0,
  ...over,
});

test("environments add up by version, the largest group first", () => {
  const sum = together([
    environment({ agents: 1, reporting_only: 1, running: [{ policy: ref(1), agents: 1 }] }),
    environment({
      agents: 5,
      running: [{ policy: ref(2), agents: 3 }, { policy: ref(1), agents: 1 }, { agents: 1 }],
    }),
  ]);
  assert.deepEqual(sum, { agents: 6, reportingOnly: 1, running: [{ policy: ref(2), agents: 3 }, { policy: ref(1), agents: 2 }, { agents: 1 }] });
});

test("a canary that reaches nobody is named with zero instances", () => {
  assert.deepEqual(runningUnder(assignment(2), [{ policy: ref(1), agents: 4 }]), [
    { policy: ref(2), agents: 0 },
    { policy: ref(1), agents: 4 },
  ]);
});

test("an environment without instances counts what it is assigned, one without an assignment is uncovered", () => {
  assert.deepEqual(policiesOf([environment({ assignment: assignment(2) }), environment({})]), { policies: [ref(2)], uncovered: true });
});
