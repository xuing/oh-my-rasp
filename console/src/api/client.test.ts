import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "./errors.ts";
import { createPolicy } from "./gen/sdk.gen.ts";

// The session module follows other tabs through window's storage event; a bare EventTarget stands in for window here.
Object.assign(globalThis, { window: new EventTarget() });
await import("./client.ts");
const { beginSession, currentPerson, endSession, expireSession, forGeneration, settleForGeneration } = await import("../lib/session.ts");

const later = new Date(Date.now() + 3_600_000).toISOString();

test("a request the contract refuses is never sent, and fails on its fields as invalid input, not as a lost connection", async () => {
  let fetches = 0;
  const request = createPolicy({
    body: { description: "x".repeat(501) } as Parameters<typeof createPolicy>[0]["body"],
    fetch: async () => {
      fetches += 1;
      return new Response("{}", { status: 201 });
    },
  });
  await assert.rejects(request, (error) => {
    assert.ok(error instanceof ApiError);
    assert.equal(error.code, "invalid_request");
    assert.deepEqual(
      error.fields.map((field) => [field.path, field.code]),
      [
        ["/name", "required"],
        ["/description", "too_long"],
      ],
    );
    return true;
  });
  assert.equal(fetches, 0);
});

test("a write's answer is gone from the cache once nothing shows it", async () => {
  const { createQueryClient } = await import("./client.ts");
  const { MutationObserver } = await import("@tanstack/react-query");
  const queryClient = createQueryClient();
  const observer = new MutationObserver(queryClient, { mutationFn: async () => ({ secret: "shown once" }), meta: { invalidates: false } });
  const unsubscribe = observer.subscribe(() => undefined);
  await observer.mutate(undefined);
  observer.reset();
  unsubscribe();
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.deepEqual(
    queryClient
      .getMutationCache()
      .getAll()
      .map((mutation) => mutation.state.data),
    [],
  );
});

test("the console is a new one for each person, and the same one for a person who signs in again after expiry", () => {
  beginSession({ token: "token-a", userId: "user-a", expiresAt: later });
  const a = currentPerson();
  expireSession("token-a");
  beginSession({ token: "token-a2", userId: "user-a", expiresAt: later });
  assert.equal(currentPerson(), a);
  beginSession({ token: "token-b", userId: "user-b", expiresAt: later });
  assert.notEqual(currentPerson().generation, a.generation);
  endSession();
  beginSession({ token: "token-a3", userId: "user-a", expiresAt: later });
  // Leaving and coming back is a new console too: nothing the earlier one held is shown again.
  assert.equal(currentPerson().userId, "user-a");
  assert.notEqual(currentPerson().generation, a.generation);
});

test("work a person started settles for them, and never for whoever is signed in by the time it ends", async () => {
  beginSession({ token: "token-c", userId: "user-c", expiresAt: later });
  const { generation } = currentPerson();
  const acted: string[] = [];
  const toast = forGeneration(generation, (text: string) => acted.push(text));
  toast?.("saved");
  assert.equal(await settleForGeneration(generation, Promise.resolve("answer")), "answer");

  let finish: (value: string) => void = () => undefined;
  const late = settleForGeneration(generation, new Promise<string>((resolve) => (finish = resolve)));
  beginSession({ token: "token-d", userId: "user-d", expiresAt: later });
  toast?.("saved after leaving");
  finish("answer for C");
  const outcome = await Promise.race([late, new Promise((resolve) => setTimeout(() => resolve("never settled"), 20))]);
  assert.equal(outcome, "never settled");
  assert.deepEqual(acted, ["saved"]);
});
