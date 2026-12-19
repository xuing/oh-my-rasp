import { appendFileSync, existsSync, readFileSync, rmSync } from "node:fs";
import { statePath } from "./env";

/**
 * What this run created, by id, written the moment each object exists: by the seed, by a test's own API calls and by
 * the browser. Teardown removes exactly these and nothing else, so an object is never judged by a name someone could
 * give anything; a run that dies midway leaves its ledger for the next setup to finish.
 */
export type OwnedKind = "alert_rule" | "application" | "policy" | "user";
export type Owned = { kind: OwnedKind; id: string };

const ledger = () => statePath("owned.jsonl");

const member = (value: unknown, ...keys: string[]) =>
  keys.reduce<unknown>((node, key) => (node !== null && typeof node === "object" ? (node as Record<string, unknown>)[key] : undefined), value);

/** The operations that create something a run must remove, and where each answer carries the new id. */
const creations: { kind: OwnedKind; path: string; id: (body: unknown) => unknown }[] = [
  { kind: "application", path: "/api/v1/applications", id: (body) => member(body, "application", "id") },
  { kind: "policy", path: "/api/v1/policies", id: (body) => member(body, "id") },
  { kind: "user", path: "/api/v1/users", id: (body) => member(body, "id") },
  { kind: "alert_rule", path: "/api/v1/alert-rules", id: (body) => member(body, "id") },
];

/** Records the object a successful create answered with; any other request is ignored. */
export async function recordCreation(method: string, url: string, status: number, body: () => Promise<unknown>) {
  if (method.toUpperCase() !== "POST" || status !== 201) return;
  const creation = creations.find((candidate) => candidate.path === new URL(url).pathname);
  if (!creation) return;
  const id = creation.id(await body());
  if (typeof id === "string") appendFileSync(ledger(), `${JSON.stringify({ kind: creation.kind, id } satisfies Owned)}\n`);
}

export function owned(): Owned[] {
  if (!existsSync(ledger())) return [];
  return readFileSync(ledger(), "utf8")
    .split("\n")
    .filter(Boolean)
    .map((line) => JSON.parse(line) as Owned);
}

export const forgetOwned = () => rmSync(ledger(), { force: true });
