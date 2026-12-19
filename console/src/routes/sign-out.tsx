import { createFileRoute, useRouter } from "@tanstack/react-router";
import { useEffect, useRef } from "react";
import { logout } from "@/api/gen/sdk.gen";
import { endSessionIf, sessionState } from "@/lib/session";
import { RoutePending } from "@/shell/route-states";

/**
 * Signing out is leaving the signed-in pages: the navigation here passes every discard guard first, like any other
 * leave, so unsaved edits are asked about while the session still holds them. Arriving revokes the token (a server
 * that cannot be reached, or does not answer within a few seconds, does not keep anyone signed in here), ends the
 * session in every tab unless someone signed in again meanwhile, and loads the sign-in page afresh, so no cache,
 * request or callback of the person who left stays in memory.
 */
export const Route = createFileRoute("/sign-out")({ component: SignOut });

function SignOut() {
  const router = useRouter();
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const leaving = sessionState();
    void (leaving.kind === "active" ? logout({ signal: AbortSignal.timeout(5_000) }).catch(() => undefined) : Promise.resolve())
      .then(() => endSessionIf(leaving))
      .then(() => router.navigate({ to: "/login", replace: true, reloadDocument: true }));
  }, [router]);
  return <RoutePending />;
}
