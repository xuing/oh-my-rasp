import { existsSync, readFileSync, rmSync, writeFileSync, appendFileSync } from "node:fs";
import { baseURL, statePath } from "./env";

/**
 * What this run created, by id, written the moment each object exists: by the seed, by a test's own API calls and by
 * the browser. Teardown removes exactly these and nothing else, so an object is never judged by a name someone could
 * give anything; what could not be removed stays in the ledger for the next run against the same stack.
 */
export type OwnedKind = "alert_rule" | "application" | "event" | "policy" | "user";
export type Owned = { kind: OwnedKind; id: string };

const ledger = () => statePath("owned.jsonl");

const member = (value: unknown, ...keys: string[]) =>
  keys.reduce<unknown>((node, key) => (node !== null && typeof node === "object" ? (node as Record<string, unknown>)[key] : undefined), value);

/** The operations that create something a run must remove: the answer that means it exists, and where it says the id. */
const creations: { kind: OwnedKind; path: string; status: number; id: (body: unknown) => unknown }[] = [
  { kind: "application", path: "/api/v1/applications", status: 201, id: (body) => member(body, "application", "id") },
  { kind: "policy", path: "/api/v1/policies", status: 201, id: (body) => member(body, "id") },
  { kind: "user", path: "/api/v1/users", status: 201, id: (body) => member(body, "id") },
  { kind: "alert_rule", path: "/api/v1/alert-rules", status: 201, id: (body) => member(body, "id") },
  { kind: "event", path: "/api/v1/events/attack", status: 202, id: (body) => member(body, "id") },
  { kind: "event", path: "/api/v1/events/hook", status: 202, id: (body) => member(body, "id") },
];

/**
 * Records the object a successful create answered with; any other request, or one to another origin, is ignored. A
 * create that succeeded without an id this can read is an error: the object would exist with nothing to remove it.
 */
export async function recordCreation(method: string, url: string, status: number, body: () => Promise<unknown>) {
  const target = new URL(url);
  if (method.toUpperCase() !== "POST" || target.origin !== new URL(baseURL).origin) return;
  const creation = creations.find((candidate) => candidate.path === target.pathname && candidate.status === status);
  if (!creation) return;
  const id = creation.id(await body().catch(() => undefined));
  if (typeof id !== "string" || id === "")
    throw new Error(`POST ${target.pathname} created a ${creation.kind} whose id could not be read, so it cannot be removed`);
  appendFileSync(ledger(), `${JSON.stringify({ kind: creation.kind, id } satisfies Owned)}\n`);
}

export function owned(): Owned[] {
  if (!existsSync(ledger())) return [];
  return readFileSync(ledger(), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as Owned);
}

/** Replaces the ledger with what is still to be removed; an empty one is deleted. */
export function keepOwned(remaining: readonly Owned[]) {
  if (remaining.length === 0) rmSync(ledger(), { force: true });
  else writeFileSync(ledger(), remaining.map((object) => `${JSON.stringify(object)}\n`).join(""));
}
