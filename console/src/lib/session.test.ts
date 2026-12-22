import assert from "node:assert/strict";
import { test } from "node:test";

// The session module follows other tabs through window's storage event; a bare EventTarget stands in for window here.
Object.assign(globalThis, { window: new EventTarget() });
const { beginSession, endSessionIf, sessionState, sessionUserId } = await import("./session.ts");

const later = () => new Date(Date.now() + 3_600_000).toISOString();

test("a sign-out that finishes after someone else signed in leaves the newer session alone", () => {
  beginSession({ token: "token-a", userId: "user-a", expiresAt: later() });
  const leaving = sessionState();
  beginSession({ token: "token-b", userId: "user-b", expiresAt: later() });
  endSessionIf(leaving);
  assert.equal(sessionUserId(), "user-b");
});

test("a sign-out that finishes with its session still current ends it", () => {
  beginSession({ token: "token-c", userId: "user-c", expiresAt: later() });
  endSessionIf(sessionState());
  assert.equal(sessionState().kind, "anonymous");
});
