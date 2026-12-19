import { zAlertTarget } from "../../api/gen/zod.gen.ts";
import type { Catalog } from "../../i18n/catalog.ts";

/** A webhook target as the contract takes it: an absolute http(s) URL written with its `//` authority. */
export const isTarget = (value: string) => zAlertTarget.safeParse(value).success;

/**
 * Only scheme and host: enough to recognise a target without printing a token kept in its path. Text the contract
 * would not take as a target (`https:/token/path` parses with the token as its host) is never printed, since
 * nothing says which part of it is secret.
 */
export function targetHost(t: Catalog, target: string) {
  if (!isTarget(target)) return t.alerts.targetUnreadable;
  const url = new URL(target);
  return `${url.protocol}//${url.host}`;
}
