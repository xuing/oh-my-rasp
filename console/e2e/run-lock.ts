import { readFileSync, rmSync, writeFileSync } from "node:fs";
import { baseURL, statePath } from "./env";

const lock = () => statePath("run.lock");

const alive = (pid: number) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

/**
 * One run at a time against a stack from this checkout: two would share the seed, the stored session and the ledger.
 * A lock left by a run that no longer exists is taken over.
 */
export function takeRunLock() {
  try {
    writeFileSync(lock(), String(process.pid), { flag: "wx" });
  } catch {
    const holder = Number(readFileSync(lock(), "utf8"));
    if (holder !== process.pid && alive(holder)) throw new Error(`Another live-suite run against ${baseURL} is in progress (process ${holder}).`);
    writeFileSync(lock(), String(process.pid));
  }
}

export const releaseRunLock = () => rmSync(lock(), { force: true });
