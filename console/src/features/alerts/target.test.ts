import assert from "node:assert/strict";
import { test } from "node:test";
import { en } from "../../i18n/en.ts";
import { isTarget, targetHost } from "./target.ts";

test("a target shows only its scheme and host, and nothing of text that is not a target", () => {
  assert.equal(targetHost(en, "https://hooks.example.com/services/T0/B0/secret"), "https://hooks.example.com");
  assert.equal(targetHost(en, "http://10.0.0.5:8080/hook?token=secret"), "http://10.0.0.5:8080");
  // The URL parser reads the token here as a host; the contract does not take it as a target at all.
  assert.equal(targetHost(en, "https:/private-token/path"), en.alerts.targetUnreadable);
  assert.equal(targetHost(en, "ftp://files.example.com/drop"), en.alerts.targetUnreadable);
  assert.equal(targetHost(en, "hooks.example.com/secret"), en.alerts.targetUnreadable);
  assert.equal(isTarget("https:/private-token/path"), false);
  assert.equal(isTarget("https://hooks.example.com/x"), true);
});
