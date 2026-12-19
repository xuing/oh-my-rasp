import { useQuery } from "@tanstack/react-query";
import { getSystemSettingsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { Agent, AgentPolicyStatus, AgentStatus as Status } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { Badge, type BadgeTone, StatusDot } from "@/ui/badge";
import { RelativeTime } from "@/ui/time";

const policyTones: Record<AgentPolicyStatus, BadgeTone> = { in_sync: "neutral", drift: "warn", refused: "danger", unknown: "outline", unassigned: "outline" };

export function AgentStatus({ agent }: { agent: Pick<Agent, "status" | "last_seen_at"> }) {
  const { t } = useI18n();
  return (
    <span className="flex items-center gap-2 whitespace-nowrap">
      <StatusDot tone={agent.status === "online" ? "ok" : "off"} />
      {t.agents.status[agent.status]}
      {agent.status === "offline" ? (
        <>
          <span aria-hidden className="text-fg-subtle">
            ·
          </span>
          <RelativeTime value={agent.last_seen_at} className="text-fg-muted" />
        </>
      ) : null}
    </span>
  );
}

export function PolicyStatusBadge({ status }: { status: AgentPolicyStatus }) {
  const { t } = useI18n();
  return <Badge tone={policyTones[status]}>{t.agents.policyStatus[status]}</Badge>;
}

export function EffectivePolicyCell({ agent }: { agent: Agent }) {
  const { t } = useI18n();
  const policy = agent.effective_policy;
  if (!policy) return <span className="text-fg-subtle">{t.agents.policyStatus.unassigned}</span>;
  return (
    <span className="flex min-w-0 items-center gap-2">
      <span className="truncate">
        {policy.policy_name} <span className="text-fg-subtle">v{policy.version}</span>
      </span>
      {policy.rollout !== "full" ? <Badge tone="accent">{t.agents.rollout[policy.rollout]}</Badge> : null}
      {agent.policy_status === "drift" || agent.policy_status === "refused" ? <PolicyStatusBadge status={agent.policy_status} /> : null}
    </span>
  );
}

/**
 * How an instance's version compares with the configured minimum, naming the minimum when it lags, so "below" says
 * below what. Nothing for a version that meets it.
 */
export function VersionStatusBadge({ status }: { status: Agent["version_status"] }) {
  const { t } = useI18n();
  const minimum = useQuery({ ...getSystemSettingsOptions(), enabled: status === "outdated", select: (settings) => settings.agent_minimum_version });
  if (status === "current") return null;
  if (status === "unknown") return <Badge tone="outline">{t.agents.versionStatus.unknown}</Badge>;
  return <Badge tone="warn">{minimum.data ? t.agents.below(minimum.data) : t.agents.versionStatus.outdated}</Badge>;
}

/** A status the daemon reported, in the reader's language when it is one the console knows. */
export const reportedStatusLabel = (t: Catalog, reported: string) => (reported in t.agents.status ? t.agents.status[reported as Status] : reported);
