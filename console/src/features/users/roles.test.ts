import assert from "node:assert/strict";
import { test } from "node:test";
import { primaryRole } from "./roles.ts";

test("a user's strongest role is the one shown and edited", () => {
  assert.equal(primaryRole({ roles: ["viewer", "admin"] }), "admin");
  assert.equal(primaryRole({ roles: ["security_engineer", "viewer"] }), "security_engineer");
  assert.equal(primaryRole({ roles: [] }), "viewer");
});
