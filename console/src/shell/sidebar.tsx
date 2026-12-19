import { Link } from "@tanstack/react-router";
import type { ReactNode } from "react";
import { useApplications, useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { StatusDot } from "@/ui/badge";
import { AppSwitcher } from "./app-switcher";
import { Brand } from "./brand";
import { useCurrentApp } from "./app-scope";
import { adminPages, appPages, organizationPages, visiblePages } from "./nav";
import { UserMenu } from "./user-menu";

const navItem =
  "flex h-8 items-center gap-2.5 rounded-md px-2 text-sm text-fg-muted transition-colors outline-none " +
  "hover:bg-surface-2 hover:text-fg focus-visible:ring-2 focus-visible:ring-ring/40 [&_svg]:size-4 [&_svg]:shrink-0 " +
  "data-[status=active]:bg-surface-3 data-[status=active]:font-medium data-[status=active]:text-fg data-[status=active]:[&_svg]:text-accent-text";

function NavSection({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="grid gap-0.5">
      <p className="px-2 pb-1 text-[11px] font-medium tracking-wide text-fg-subtle uppercase">{label}</p>
      {children}
    </div>
  );
}

function FleetStatus() {
  const { t, fmt } = useI18n();
  const apps = useApplications();
  const { app } = useCurrentApp();
  const { can } = useMe();
  const fleet =
    app?.fleet ?? apps.reduce((sum, each) => ({ online: sum.online + each.fleet.online, total: sum.total + each.fleet.total }), { online: 0, total: 0 });
  const label = fleet.total > 0 ? t.shell.fleetOnline(fmt.number(fleet.online), fmt.number(fleet.total)) : t.shell.fleetNone;
  const dot = <StatusDot tone={fleet.online > 0 ? "ok" : "off"} />;
  if (!app || !can("agents:read")) {
    return (
      <p className="flex items-center gap-2 px-2 text-xs text-fg-muted">
        {dot}
        {label}
      </p>
    );
  }
  return (
    <Link
      to="/apps/$appId/instances"
      params={{ appId: app.id }}
      aria-label={`${label}. ${t.shell.instancesLink}`}
      className="flex items-center gap-2 rounded-md px-2 py-1 text-xs text-fg-muted hover:bg-surface-2 hover:text-fg"
    >
      {dot}
      {label}
    </Link>
  );
}

/** The navigation, in the desktop rail and in the phone drawer, which `onNavigate` closes on any choice, the current page included. */
export function Sidebar({ onNavigate }: { onNavigate?: () => void }) {
  const { t } = useI18n();
  const { can } = useMe();
  const { app, env } = useCurrentApp();
  const admin = visiblePages(adminPages, can);
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="px-4 pt-4 pb-3">
        <Link to="/" onClick={onNavigate} className="inline-flex rounded-md outline-none focus-visible:ring-2 focus-visible:ring-ring/40">
          <Brand />
        </Link>
      </div>
      <div className="px-3 pb-3">
        <AppSwitcher onNavigate={onNavigate} />
      </div>
      <nav aria-label={t.nav.sectionApplication} className="grid min-h-0 flex-1 content-start gap-5 overflow-y-auto px-3 pb-4">
        {app ? (
          <NavSection label={t.nav.sectionApplication}>
            {visiblePages(appPages, can).map(({ to, label, icon: Icon }) => (
              <Link
                key={to}
                to={to}
                params={{ appId: app.id }}
                search={env ? { env } : {}}
                activeOptions={{ includeSearch: false }}
                onClick={onNavigate}
                className={navItem}
              >
                <Icon />
                {label(t)}
              </Link>
            ))}
          </NavSection>
        ) : null}
        <NavSection label={t.nav.sectionOrganization}>
          {visiblePages(organizationPages, can).map(({ to, label, icon: Icon }) => (
            <Link key={to} to={to} activeOptions={{ includeSearch: false }} onClick={onNavigate} className={navItem}>
              <Icon />
              {label(t)}
            </Link>
          ))}
        </NavSection>
        {admin.length > 0 ? (
          <NavSection label={t.nav.sectionAdmin}>
            {admin.map(({ to, label, icon: Icon }) => (
              <Link key={to} to={to} onClick={onNavigate} className={navItem}>
                <Icon />
                {label(t)}
              </Link>
            ))}
          </NavSection>
        ) : null}
      </nav>
      <div className="grid gap-2 border-t p-3">
        <FleetStatus />
        <UserMenu />
      </div>
    </div>
  );
}
