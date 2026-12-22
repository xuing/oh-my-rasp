import { zAlertTarget } from "../../api/gen/zod.gen.ts";
import type { Catalog } from "../../i18n/catalog.ts";

/**
 * What the contract describes and its pattern does not yet hold: after `//`, an authority that names a host, with no
 * user information, and no backslash anywhere. `https:///token`, `https:////token` and `https://host\token` all reach
 * `new URL` as a host or path the operator never wrote, and `user:password@` is a credential.
 */
const namedHost = /^https?:\/\/[^/\\?#@\s]+(?:[/?#][^\\\s]*)?$/;

/** A webhook target as the contract takes it: an absolute http(s) URL whose authority names a host and nothing more. */
export const isTarget = (value: string) => zAlertTarget.safeParse(value).success && namedHost.test(value);

/**
 * Only scheme and host: enough to recognise a target without printing a token kept in its path. Text that is not a
 * target (`https:///token/path` parses with the token as its host) is never printed, since nothing says which part
 * of it is secret.
 */
export function targetHost(t: Catalog, target: string) {
  if (!isTarget(target)) return t.alerts.targetUnreadable;
  const url = new URL(target);
  return `${url.protocol}//${url.host}`;
}
