import { existsSync, readFileSync, rmSync } from "node:fs";
import { adminClient, signOut } from "./api";
import { statePath } from "./env";
import { forgetOwned } from "./owned";
import { removeOwned } from "./seed";

/** The browser's saved session, which the setup signed in for every test. */
function savedToken() {
  const path = statePath("admin.json");
  if (!existsSync(path)) return undefined;
  const state = JSON.parse(readFileSync(path, "utf8")) as { origins: { localStorage: { name: string; value: string }[] }[] };
  const stored = state.origins[0]?.localStorage.find((entry) => entry.name === "ohmyrasp.session")?.value;
  return stored ? (JSON.parse(stored) as { token: string }).token : undefined;
}

/**
 * Removes what the run's ledger lists, keeping the ledger if something refused so the next setup retries it, and in
 * any case ends both admin sessions and deletes the stored authentication.
 */
export default async function globalTeardown() {
  const browserToken = savedToken();
  const { client, session } = await adminClient();
  try {
    await removeOwned(client);
    forgetOwned();
  } finally {
    if (browserToken) await signOut(browserToken);
    await signOut(session.token);
    rmSync(statePath("admin.json"), { force: true });
    rmSync(statePath("seed.json"), { force: true });
  }
}
