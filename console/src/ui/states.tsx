import { AlertTriangle, type LucideIcon } from "lucide-react";
import type { ReactNode } from "react";
import { errorMessage } from "@/api/errors";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Button } from "./button";

export type EmptyStateProps = {
  icon?: LucideIcon;
  title: ReactNode;
  description?: ReactNode;
  action?: ReactNode;
  className?: string;
};

export function EmptyState({ icon: Icon, title, description, action, className }: EmptyStateProps) {
  return (
    <div className={cn("flex flex-col items-center justify-center gap-2 px-6 py-12 text-center", className)}>
      {Icon ? (
        <div className="mb-1 grid size-10 place-items-center rounded-full bg-surface-2 text-fg-subtle">
          <Icon className="size-5" />
        </div>
      ) : null}
      <p className="text-sm font-medium text-fg">{title}</p>
      {description ? <p className="max-w-md text-sm text-fg-muted">{description}</p> : null}
      {action ? <div className="mt-2">{action}</div> : null}
    </div>
  );
}

export function ErrorState({ error, onRetry, className }: { error: unknown; onRetry?: () => void; className?: string }) {
  const { t } = useI18n();
  return (
    <div role="alert" className={cn("flex flex-col items-center gap-2 px-6 py-10 text-center", className)}>
      <AlertTriangle className="size-5 text-danger-text" />
      <p className="text-sm font-medium">{t.common.loadFailed}</p>
      <p className="max-w-md text-sm text-fg-muted">{errorMessage(error, t)}</p>
      {onRetry ? (
        <Button size="sm" onClick={onRetry} className="mt-1">
          {t.common.retry}
        </Button>
      ) : null}
    </div>
  );
}

export function Skeleton({ className }: { className?: string }) {
  return <div aria-hidden className={cn("animate-pulse rounded bg-surface-3", className)} />;
}

export function Notice({
  tone = "neutral",
  title,
  children,
  action,
  className,
}: {
  tone?: "neutral" | "warn" | "danger" | "accent";
  title?: ReactNode;
  children?: ReactNode;
  action?: ReactNode;
  className?: string;
}) {
  const tones = {
    neutral: "border-border bg-surface-2 text-fg",
    warn: "border-warn/40 bg-warn/10 text-fg",
    danger: "border-danger/40 bg-danger/8 text-fg",
    accent: "border-accent/50 bg-accent-soft text-fg",
  };
  return (
    <div
      role={tone === "danger" ? "alert" : undefined}
      className={cn("flex flex-wrap items-start gap-3 rounded-lg border px-3.5 py-3 text-sm", tones[tone], className)}
    >
      <div className="grid min-w-0 flex-1 gap-0.5">
        {title ? <p className="font-medium">{title}</p> : null}
        {children ? <div className="text-fg-muted">{children}</div> : null}
      </div>
      {action}
    </div>
  );
}
