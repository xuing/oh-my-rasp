import assert from "node:assert/strict";
import { test } from "node:test";
import { CancelledError } from "@tanstack/react-query";
import { ApiError } from "./errors.ts";
import { createPolicy } from "./gen/sdk.gen.ts";

// The session module follows other tabs through window's storage event; a bare EventTarget stands in for window here.
Object.assign(globalThis, { window: new EventTarget() });
await import("./client.ts");
const { beginSession, expireSession } = await import("../lib/session.ts");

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
  const { queryClient } = await import("./client.ts");
  const { MutationObserver } = await import("@tanstack/react-query");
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

test("a change of person removes every cached answer, and one still on its way for the previous person lands nowhere", async () => {
  const { queryClient } = await import("./client.ts");
  beginSession({ token: "token-a", userId: "user-a", expiresAt: later });
  queryClient.setQueryData(["me"], { name: "A" });
  let answer: (value: { name: string }) => void = () => undefined;
  const late = queryClient.fetchQuery({ queryKey: ["applications"], queryFn: () => new Promise<{ name: string }>((resolve) => (answer = resolve)) });

  beginSession({ token: "token-b", userId: "user-b", expiresAt: later });
  assert.equal(queryClient.getQueryData(["me"]), undefined);
  // The previous person's request is abandoned: whatever it answers is never cached.
  await assert.rejects(late, CancelledError);
  answer({ name: "A's applications" });
  assert.equal(queryClient.getQueryData(["applications"]), undefined);
  assert.deepEqual(queryClient.getQueryCache().getAll(), []);
});

test("the same person signing in again after their session expired keeps what is cached", async () => {
  const { queryClient } = await import("./client.ts");
  beginSession({ token: "token-c1", userId: "user-c", expiresAt: later });
  queryClient.setQueryData(["me"], { name: "C" });
  expireSession("token-c1");
  beginSession({ token: "token-c2", userId: "user-c", expiresAt: later });
  assert.deepEqual(queryClient.getQueryData(["me"]), { name: "C" });
  queryClient.removeQueries();
});
