import type { BaselineStatus, Dependency } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { Badge, type BadgeTone } from "@/ui/badge";
import { Tooltip } from "@/ui/controls";
import { SeverityBadge } from "../events/presentation";
import { highestFix } from "./fixes";

const statusTones: Record<BaselineStatus, BadgeTone> = { failed: "danger", warning: "warn", passed: "accent", suppressed: "outline" };

export function FindingStatus({ status }: { status: BaselineStatus }) {
  const { t } = useI18n();
  return <Badge tone={statusTones[status]}>{t.software.statuses[status]}</Badge>;
}

export function KevBadge() {
  const { t } = useI18n();
  return (
    <Tooltip content={t.software.exploitedHint}>
      <Badge tone="critical" className="font-semibold">
        {t.software.kev}
      </Badge>
    </Tooltip>
  );
}

/** The worst vulnerability, whether any is known to be exploited, and how many there are. */
export function VulnerabilitySummary({ dependency }: { dependency: Dependency }) {
  const { t, fmt } = useI18n();
  const count = dependency.vulnerabilities.length;
  if (count === 0) return <span className="text-sm text-fg-subtle">{t.software.noneKnown}</span>;
  return (
    <span className="flex items-center gap-1.5">
      <SeverityBadge severity={dependency.max_severity ?? "unknown"} />
      {dependency.known_exploited ? <KevBadge /> : null}
      <span className="text-xs text-fg-muted tnum">{t.software.vulnerabilityCount(count, fmt.number(count))}</span>
    </span>
  );
}

/** The version that fixes every vulnerability of a dependency: the highest of their fixes. Says so when some have none yet. */
export function FixedIn({ dependency }: { dependency: Dependency }) {
  const { t } = useI18n();
  if (dependency.vulnerabilities.length === 0) return null;
  const fixed = highestFix(dependency.vulnerabilities);
  if (!fixed) return <span className="text-fg-subtle">{t.software.noFix}</span>;
  return (
    <span className="grid min-w-0">
      <span className="truncate font-mono text-[13px]">{fixed.version}</span>
      {fixed.unfixed > 0 ? <span className="truncate text-xs text-fg-subtle">{t.software.withoutFix(fixed.unfixed)}</span> : null}
    </span>
  );
}
