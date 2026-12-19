import { useSyncExternalStore } from "react";
import { z } from "zod";
import { readStored, writeStored } from "./storage";

const storedSession = z.object({
  token: z.string().min(1),
  userId: z.string().min(1),
  expiresAt: z.string(),
});

export type Session = z.infer<typeof storedSession>;

/**
 * anonymous: nobody signed in. active: requests carry the token.
 * expired: the server rejected the token mid-session; the page stays mounted
 * (unsaved input survives) and a dialog asks the same user to sign in again.
 */
export type SessionState = { kind: "anonymous" } | { kind: "active"; session: Session } | { kind: "expired"; userId: string };

type Listener = (next: SessionState, previous: SessionState) => void;

const storageKey = "ohmyrasp.session";
const listeners = new Set<Listener>();

function parse(raw: string): Session | undefined {
  try {
    const parsed = storedSession.safeParse(JSON.parse(raw));
    if (parsed.success && Date.parse(parsed.data.expiresAt) > Date.now()) return parsed.data;
  } catch {
    // Not JSON: the same as an expired session.
  }
  return undefined;
}

/** The stored session, if it is still usable. An expired or unreadable one is removed, so no stale token stays behind. */
function load(): SessionState {
  const raw = readStored(storageKey);
  if (!raw) return { kind: "anonymous" };
  const session = parse(raw);
  if (session) return { kind: "active", session };
  writeStored(storageKey, null);
  return { kind: "anonymous" };
}

// The previous console kept its bearer token under this key; signing out of this one must not leave it behind.
writeStored("ohmyrasp.console.session", null);
let state: SessionState = load();

function set(next: SessionState, persist: boolean) {
  const previous = state;
  state = next;
  if (persist) writeStored(storageKey, next.kind === "active" ? JSON.stringify(next.session) : null);
  for (const listener of listeners) listener(next, previous);
}

// Another tab signed in or out: follow it, so every tab acts as the same user.
window.addEventListener("storage", (event) => {
  if (event.key !== storageKey) return;
  const next = load();
  if (next.kind === "anonymous" && state.kind === "expired") return;
  set(next, false);
});

export function sessionState(): SessionState {
  return state;
}

export function sessionToken(): string | undefined {
  return state.kind === "active" ? state.session.token : undefined;
}

export function sessionUserId(value: SessionState = state): string | undefined {
  if (value.kind === "active") return value.session.userId;
  if (value.kind === "expired") return value.userId;
  return undefined;
}

export function beginSession(session: Session): void {
  set({ kind: "active", session }, true);
}

/** Expire only if `token` is still the current one; a late 401 from an old token must not end a newer session. */
export function expireSession(token: string): void {
  if (state.kind === "active" && state.session.token === token) {
    set({ kind: "expired", userId: state.session.userId }, true);
  }
}

export function endSession(): void {
  set({ kind: "anonymous" }, true);
}

/** Ends the session only if it is still `leaving`: a sign-out that finishes after someone signed in elsewhere leaves that newer session alone. */
export function endSessionIf(leaving: SessionState): void {
  if (state === leaving) endSession();
}

export function subscribeSession(listener: Listener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

export function useSession(): SessionState {
  return useSyncExternalStore(subscribeSession, sessionState);
}
