import { writeFileSync } from "node:fs";
import { adminClient } from "./api";
import { baseURL, statePath } from "./env";
import { takeRunLock } from "./run-lock";
import { removeOwned, seed } from "./seed";

/**
 * Takes the stack's run lock, finishes the cleanup of an earlier run against this stack that died before its teardown
 * (failing if any of it cannot be confirmed), then signs the admin in once, stores the browser state every test starts
 * from, and seeds the run's application.
 */
export default async function globalSetup() {
  takeRunLock();
  const { client, session } = await adminClient();
  await removeOwned(client);
  const stored = JSON.stringify({ token: session.token, userId: session.user_id, expiresAt: session.expires_at });
  writeFileSync(
    statePath("admin.json"),
    JSON.stringify({ cookies: [], origins: [{ origin: new URL(baseURL).origin, localStorage: [{ name: "ohmyrasp.session", value: stored }] }] }),
  );
  writeFileSync(statePath("seed.json"), JSON.stringify(await seed(client), null, 2));
}
