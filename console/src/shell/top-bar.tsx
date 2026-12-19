import { Link, useNavigate } from "@tanstack/react-router";
import { Menu as MenuIcon, Search } from "lucide-react";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { Select } from "@/ui/select";
import { Kbd } from "@/ui/text";
import { BrandMark } from "./brand";
import { useCurrentApp, withEnvironment } from "./app-scope";

const allEnvironments = "*";

function EnvironmentScope() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { app, env } = useCurrentApp();
  if (!app || app.environments.length === 0) return null;
  const options = [
    { value: allEnvironments, label: t.shell.allEnvironments },
    ...app.environments.map((environment) => ({ value: environment.id, label: environment.name })),
  ];
  return (
    <Select
      aria-label={t.shell.environment}
      className="h-8 w-auto max-w-56 min-w-36"
      value={env ?? allEnvironments}
      options={options}
      onValueChange={(value) => void navigate({ to: ".", search: (previous) => withEnvironment(previous, value === allEnvironments ? undefined : value) })}
    />
  );
}

export function TopBar({ onOpenNav, onOpenCommand }: { onOpenNav: () => void; onOpenCommand: () => void }) {
  const { t } = useI18n();
  const { inAppRoute } = useCurrentApp();
  const mod = navigator.platform.toLowerCase().includes("mac") ? "⌘" : "Ctrl";
  return (
    <header className="sticky top-0 z-30 flex h-12 shrink-0 items-center gap-2 border-b bg-bg/85 px-3 backdrop-blur-md sm:px-4">
      <Button variant="ghost" size="icon-sm" className="lg:hidden" aria-label={t.nav.openMenu} onClick={onOpenNav}>
        <MenuIcon />
      </Button>
      <Link to="/" className="lg:hidden" aria-label={t.product}>
        <BrandMark className="size-6" />
      </Link>
      {inAppRoute ? <EnvironmentScope /> : null}
      <button
        type="button"
        onClick={onOpenCommand}
        aria-label={t.shell.commandMenu}
        className="ml-auto flex h-8 w-9 items-center gap-2 rounded-md border bg-surface px-2.5 text-sm text-fg-subtle shadow-raise transition-colors hover:text-fg-muted sm:w-64"
      >
        <Search className="size-4 shrink-0" />
        <span className="hidden flex-1 truncate text-left sm:inline">{t.shell.searchPlaceholder}</span>
        <span className="hidden sm:inline">
          <Kbd>{mod} K</Kbd>
        </span>
      </button>
    </header>
  );
}
