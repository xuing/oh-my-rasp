import { existsSync, mkdirSync, readFileSync } from "node:fs";
import { resolve } from "node:path";

export const baseURL = process.env.OHMYRASP_E2E_LIVE_URL ?? "http://127.0.0.1:18091";

const stateDir = resolve(import.meta.dirname, ".state");

/** Files the global setup writes for the tests: the signed-in browser state and what it seeded. */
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

/** Prefix of every object the suite creates, so teardown removes exactly those and nothing seeded by people. */
export const runTag = `e2e-${process.env.OHMYRASP_E2E_RUN ?? Date.now().toString(36)}`;
