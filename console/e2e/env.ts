import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

/**
 * Most people open a console at http://<host>:18090, and there a browser withholds what it offers on localhost, the
 * clipboard among it. A stack on this machine is therefore opened at 0.0.0.0, which reaches it and is not localhost.
 */
export const baseURL = (process.env.OHMYRASP_E2E_LIVE_URL ?? "http://127.0.0.1:18090").replace(/^http:\/\/(127\.0\.0\.1|localhost)\b/, "http://0.0.0.0");

/**
 * One directory per stack: the signed-in browser state, the seed and the ownership ledger of a run against one stack
 * are never read by a run against another.
 */
const stateDir = resolve(import.meta.dirname, ".state", new URL(baseURL).host.replace(/[^A-Za-z0-9.-]/g, "_"));

/** Files the global setup writes for the tests: the signed-in browser state, what it seeded and what the run created. */
export function statePath(name: string) {
  mkdirSync(stateDir, { recursive: true });
  return resolve(stateDir, name);
}

/** A value from the repository's .env, the file Compose reads. Never printed. */
function rootEnv(name: string) {
  const path = resolve(import.meta.dirname, "../../.env");
  if (!existsSync(path)) return undefined;
  const line = readFileSync(path, "utf8")
    .split(/\r?\n/)
    .find((candidate) => candidate.startsWith(`${name}=`));
  return line?.slice(name.length + 1).replace(/^(["'])(.*)\1$/, "$2");
}

export function adminCredentials() {
  const setting = (name: string) =>
    process.env[`OHMYRASP_E2E_ADMIN_${name}`] ?? process.env[`OHMYRASP_BOOTSTRAP_ADMIN_${name}`] ?? rootEnv(`OHMYRASP_BOOTSTRAP_ADMIN_${name}`);
  const email = setting("EMAIL") ?? "admin@ohmyrasp.local";
  const password = setting("PASSWORD");
  if (!password) throw new Error("Set OHMYRASP_E2E_ADMIN_PASSWORD or OHMYRASP_BOOTSTRAP_ADMIN_PASSWORD (environment or ../.env) to run the live suite.");
  return { email, password };
}
