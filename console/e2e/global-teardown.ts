import { existsSync, readFileSync, rmSync } from "node:fs";
import { adminClient, signOut } from "./api";
import { statePath } from "./env";
import { releaseRunLock } from "./run-lock";
import { removeOwned } from "./seed";

/** The browser's saved session, which the setup signed in for every test; none if the file is missing or unreadable. */
function savedToken() {
  try {
    const path = statePath("admin.json");
    if (!existsSync(path)) return undefined;
    const state = JSON.parse(readFileSync(path, "utf8")) as { origins: { localStorage: { name: string; value: string }[] }[] };
    const stored = state.origins[0]?.localStorage.find((entry) => entry.name === "ohmyrasp.session")?.value;
    return stored ? (JSON.parse(stored) as { token: string }).token : undefined;
  } catch {
    return undefined;
  }
}

const quietly = (ending: Promise<unknown>) => ending.catch(() => undefined);

/**
 * Removes what the run's ledger lists (what cannot be confirmed stays there for the next run, and fails this one),
 * ends both admin sessions as far as the API answers, and whatever happened deletes the stored authentication and
 * releases the stack's run lock.
 */
export default async function globalTeardown() {
  const browserToken = savedToken();
  try {
    const { client, session } = await adminClient();
    try {
      await removeOwned(client);
    } finally {
      await quietly(signOut(session.token));
    }
  } finally {
    if (browserToken) await quietly(signOut(browserToken));
    rmSync(statePath("admin.json"), { force: true });
    rmSync(statePath("seed.json"), { force: true });
    releaseRunLock();
  }
}
