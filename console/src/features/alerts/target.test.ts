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

test("a target's authority names a host, and nothing a lenient parser would turn into one", () => {
  // Each of these reaches the URL parser with a token where the host should be, or a credential beside it.
  for (const text of [
    "https:///private-token/path",
    "https:////private-token/path",
    "https://\\private-token/path",
    "https://hooks.example.com\\private-token",
    "https://user:password@hooks.example.com/x",
    "https://@hooks.example.com/x",
  ]) {
    assert.equal(isTarget(text), false, text);
    assert.equal(targetHost(en, text), en.alerts.targetUnreadable, text);
  }
  for (const text of ["https://[::1]:8443/hook", "http://hooks.example.com", "https://hooks.example.com?token=a@b", "https://hooks.example.com/a@b#c"])
    assert.equal(isTarget(text), true, text);
});
