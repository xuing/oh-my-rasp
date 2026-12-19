import { createFileRoute, useRouter } from "@tanstack/react-router";
import { useEffect, useRef } from "react";
import { logout } from "@/api/gen/sdk.gen";
import { endSession, sessionToken } from "@/lib/session";
import { RoutePending } from "@/shell/route-states";

/**
 * Signing out is leaving the signed-in pages: the navigation here passes every discard guard first, like any other
 * leave, so unsaved edits are asked about while the session still holds them. Arriving revokes the token (a server
 * that cannot be reached does not keep anyone signed in here), ends the session in every tab, and loads the sign-in
 * page afresh, so no cache, request or callback of the person who left stays in memory.
 */
export const Route = createFileRoute("/sign-out")({ component: SignOut });

function SignOut() {
  const router = useRouter();
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const token = sessionToken();
    void (token ? logout().catch(() => undefined) : Promise.resolve())
      .then(endSession)
      .then(() => router.navigate({ to: "/login", replace: true, reloadDocument: true }));
  }, [router]);
  return <RoutePending />;
}
