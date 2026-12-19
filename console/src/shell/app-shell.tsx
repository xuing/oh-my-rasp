import { CancelledError, useQueryClient } from "@tanstack/react-query";
import { Outlet, useLocation, useNavigate } from "@tanstack/react-router";
import { Dialog as D } from "radix-ui";
import { useCallback, useEffect, useState } from "react";
import { ApiError, errorMessage } from "@/api/errors";
import { useI18n } from "@/i18n";
import { useModKey } from "@/lib/use-hotkey";
import { useSession } from "@/lib/session";
import { toast } from "@/ui/toaster";
import { CommandMenu } from "./command-menu";
import { SessionExpiredDialog } from "./session-expired-dialog";
import { Sidebar } from "./sidebar";
import { TopBar } from "./top-bar";

/** Returns to sign-in when nobody holds the session any more (signed out here or in another tab). */
function useLeaveWhenSignedOut() {
  const session = useSession();
  const navigate = useNavigate();
  const href = useLocation({ select: (location) => location.href });
  useEffect(() => {
    if (session.kind === "anonymous") void navigate({ to: "/login", search: { redirect: href }, replace: true });
  }, [session.kind, navigate, href]);
}

/**
 * A view keeps what it loaded when a refetch or the next page fails, so the failure is said here, once for however
 * many queries fail together. An expired session is the session dialog's to say. Something deleted elsewhere is not
 * kept on screen: its query starts over, and the view shows that it no longer exists.
 */
function useReportRefreshFailures() {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  useEffect(
    () =>
      queryClient.getQueryCache().subscribe((event) => {
        if (event.type !== "updated" || event.action.type !== "error" || event.query.state.data === undefined) return;
        const { error } = event.action;
        if (error instanceof CancelledError || (error instanceof ApiError && error.code === "unauthorized")) return;
        if (error instanceof ApiError && error.code === "not_found") {
          void queryClient.resetQueries({ queryKey: event.query.queryKey, exact: true });
          return;
        }
        toast.error(t.common.refreshFailed(errorMessage(error, t)), { id: "refresh-failed" });
      }),
    [queryClient, t],
  );
}

export function AppShell() {
  const { t } = useI18n();
  const [navOpen, setNavOpen] = useState(false);
  const [commandOpen, setCommandOpen] = useState(false);
  const pathname = useLocation({ select: (location) => location.pathname });
  useLeaveWhenSignedOut();
  useReportRefreshFailures();
  useModKey(
    "k",
    useCallback(() => setCommandOpen((open) => !open), []),
  );
  useEffect(() => setNavOpen(false), [pathname]);

  return (
    <div className="min-h-dvh bg-bg lg:grid lg:grid-cols-[15rem_minmax(0,1fr)]">
      <a href="#main" className="sr-only z-50 rounded-md bg-surface px-3 py-2 text-sm shadow-pop focus:not-sr-only focus:fixed focus:top-2 focus:left-2">
        {t.shell.skipToContent}
      </a>
      <aside className="sticky top-0 hidden h-dvh border-r bg-surface lg:block">
        <Sidebar />
      </aside>
      <D.Root open={navOpen} onOpenChange={setNavOpen}>
        <D.Portal>
          <D.Overlay className="fixed inset-0 z-40 bg-black/30 data-[state=open]:animate-in data-[state=open]:fade-in-0 lg:hidden" />
          <D.Content className="fixed inset-y-0 left-0 z-50 w-72 max-w-[85vw] border-r bg-surface shadow-pop data-[state=open]:animate-in data-[state=open]:slide-in-from-left lg:hidden">
            <D.Title className="sr-only">{t.nav.openMenu}</D.Title>
            <D.Description className="sr-only">{t.nav.sectionApplication}</D.Description>
            <Sidebar />
          </D.Content>
        </D.Portal>
      </D.Root>
      <div className="flex min-w-0 flex-col">
        <TopBar onOpenNav={() => setNavOpen(true)} onOpenCommand={() => setCommandOpen(true)} />
        <main id="main" tabIndex={-1} className="min-w-0 flex-1 outline-none">
          <Outlet />
        </main>
      </div>
      <CommandMenu open={commandOpen} onOpenChange={setCommandOpen} />
      <SessionExpiredDialog />
    </div>
  );
}
