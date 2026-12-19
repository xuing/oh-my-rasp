import assert from "node:assert/strict";
import { test } from "node:test";
import { ApiError } from "./errors.ts";
import { createPolicy } from "./gen/sdk.gen.ts";

// The session module follows other tabs through window's storage event; a bare EventTarget stands in for window here.
Object.assign(globalThis, { window: new EventTarget() });
await import("./client.ts");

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
