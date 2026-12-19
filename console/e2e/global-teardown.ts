import { readFileSync } from "node:fs";
import { adminClient } from "./api";
import { statePath } from "./env";
import type { Seed } from "./seed";
import { teardown } from "./seed";

export default async function globalTeardown() {
  const { tag } = JSON.parse(readFileSync(statePath("seed.json"), "utf8")) as Seed;
  const { client } = await adminClient();
  await teardown(client, tag);
}
