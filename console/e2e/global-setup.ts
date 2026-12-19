import { writeFileSync } from "node:fs";
import { adminClient } from "./api";
import { baseURL, statePath } from "./env";
import { forgetOwned } from "./owned";
import { removeOwned, seed } from "./seed";

/**
 * Finishes the cleanup of a run that died before its teardown, then signs the admin in once, stores the browser state
 * every test starts from, and seeds the run's application.
 */
export default async function globalSetup() {
  const { client, session } = await adminClient();
  await removeOwned(client);
  forgetOwned();
  const stored = JSON.stringify({ token: session.token, userId: session.user_id, expiresAt: session.expires_at });
  writeFileSync(
    statePath("admin.json"),
    JSON.stringify({ cookies: [], origins: [{ origin: new URL(baseURL).origin, localStorage: [{ name: "ohmyrasp.session", value: stored }] }] }),
  );
  writeFileSync(statePath("seed.json"), JSON.stringify(await seed(client), null, 2));
}
