import assert from "node:assert/strict";
import { test } from "node:test";
import { QueryClient } from "@tanstack/react-query";
import { ApiError } from "./errors.ts";
import { invalidatingMutationCache } from "./write-invalidation.ts";

function setup() {
  const client: QueryClient = new QueryClient({ mutationCache: invalidatingMutationCache(() => client) });
  client.setQueryData(["listApplications"], []);
  client.setQueryData(["getMe"], {});
  const stale = () => [["listApplications"], ["getMe"]].map((key) => client.getQueryState(key)?.isInvalidated);
  const write = (mutationFn: () => Promise<unknown>, meta?: { invalidates?: false }) =>
    client
      .getMutationCache()
      .build(client, { mutationFn, meta })
      .execute(undefined)
      .catch(() => undefined);
  return { client, stale, write };
}

test("a successful write leaves every cached read stale", async () => {
  const { stale, write } = setup();
  await write(async () => ({}));
  assert.deepEqual(stale(), [true, true]);
});

test("a write refused because the screen is outdated refreshes it too", async () => {
  for (const code of ["conflict", "not_found"]) {
    const { stale, write } = setup();
    await write(async () => Promise.reject(new ApiError(409, code, "")));
    assert.deepEqual(stale(), [true, true], code);
  }
});

test("a refused input or a failed connection keeps the cache, and so does a write marked as changing nothing", async () => {
  for (const error of [new ApiError(400, "invalid_request", ""), new ApiError(0, "network_error", "")]) {
    const { stale, write } = setup();
    await write(async () => Promise.reject(error));
    assert.deepEqual(stale(), [false, false], error.code);
  }
  const { stale, write } = setup();
  await write(async () => ({}), { invalidates: false });
  assert.deepEqual(stale(), [false, false]);
});
