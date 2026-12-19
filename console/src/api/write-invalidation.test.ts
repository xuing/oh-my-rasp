import assert from "node:assert/strict";
import { test } from "node:test";
import { QueryClient, QueryObserver } from "@tanstack/react-query";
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

test("a read that started before a write cannot land as the fresh answer", async () => {
  const client: QueryClient = new QueryClient({
    mutationCache: invalidatingMutationCache(() => client),
    defaultOptions: { queries: { staleTime: 15_000, retry: false } },
  });
  let release: (value: string) => void = () => undefined;
  let fetches = 0;
  const queryFn = () => (++fetches === 1 ? new Promise<string>((resolve) => (release = resolve)) : Promise.resolve("after the write"));
  const unsubscribe = new QueryObserver(client, { queryKey: ["listApplications"], queryFn }).subscribe(() => undefined);
  const write = client
    .getMutationCache()
    .build(client, { mutationFn: async () => ({}) })
    .execute(undefined);
  // The write has settled and its refetch is under way when the earlier read answers.
  await new Promise((resolve) => setTimeout(resolve, 0));
  release("before the write");
  await write;
  assert.equal(client.getQueryData(["listApplications"]), "after the write");
  assert.equal(fetches, 2);
  unsubscribe();
});

test("a refetch that fails after a write leaves the read stale and failed, never the old answer as fresh", async () => {
  const client: QueryClient = new QueryClient({
    mutationCache: invalidatingMutationCache(() => client),
    defaultOptions: { queries: { staleTime: 15_000, retry: false } },
  });
  let fetches = 0;
  const queryFn = () => (++fetches === 1 ? Promise.resolve("before the write") : Promise.reject(new ApiError(0, "network_error", "")));
  const observer = new QueryObserver(client, { queryKey: ["listApplications"], queryFn });
  const unsubscribe = observer.subscribe(() => undefined);
  await new Promise((resolve) => setTimeout(resolve, 0));
  assert.equal(observer.getCurrentResult().data, "before the write");

  await client
    .getMutationCache()
    .build(client, { mutationFn: async () => ({}) })
    .execute(undefined);
  const result = observer.getCurrentResult();
  assert.equal(fetches, 2);
  assert.equal(result.isError, true);
  assert.equal(result.isStale, true);
  assert.equal(client.getQueryState(["listApplications"])?.isInvalidated, true);
  unsubscribe();
});
