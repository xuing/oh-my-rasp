import { createFileRoute, useNavigate } from "@tanstack/react-router";
import { useEffect, useRef } from "react";
import { z } from "zod";
import { logout } from "@/api/gen/sdk.gen";
import { endSessionIf, sessionState, sessionUserId } from "@/lib/session";
import { RoutePending } from "@/shell/route-states";

/**
 * Signing out is leaving the signed-in pages: the navigation here passes every discard guard first, like any other
 * leave, so unsaved edits are asked about while the session still holds them. `user` names who asked to leave; only
 * that person is signed out, so a page that arrives here after someone else signed in (in another tab, while the
 * revocation was on its way) signs nobody out. Arriving revokes the token (a server that cannot be reached, or does not
 * answer within a few seconds, does not keep anyone signed in here) and ends the session in every tab. Ending it changes
 * the person, which mounts the console afresh on the sign-in page.
 */
export const Route = createFileRoute("/sign-out")({
  validateSearch: z.object({ user: z.string().optional().catch(undefined) }),
  component: SignOut,
});

function SignOut() {
  const navigate = useNavigate();
  const { user } = Route.useSearch();
  const started = useRef(false);
  useEffect(() => {
    if (started.current) return;
    started.current = true;
    const leaving = sessionState();
    if (leaving.kind === "anonymous") return void navigate({ to: "/login", replace: true });
    if (sessionUserId(leaving) !== user) return void navigate({ to: "/", replace: true });
    void (leaving.kind === "active" ? logout({ signal: AbortSignal.timeout(5_000) }).catch(() => undefined) : Promise.resolve()).then(() =>
      endSessionIf(leaving),
    );
  }, [navigate, user]);
  return <RoutePending />;
}
