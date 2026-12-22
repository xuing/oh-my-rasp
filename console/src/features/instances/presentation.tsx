import { useQuery } from "@tanstack/react-query";
import { getSystemSettingsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { Agent, AgentPolicyStatus, AgentStatus as Status } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { Badge, type BadgeTone, StatusDot } from "@/ui/badge";
import { RelativeTime } from "@/ui/time";

const policyTones: Record<AgentPolicyStatus, BadgeTone> = {
  in_sync: "neutral",
  drift: "warn",
  not_reported: "outline",
  refused: "danger",
  unassigned: "outline",
};

/** Whether an instance is there, when it was last if it is not, and that it cannot block if its daemon says so. */
export function AgentStatus({ agent }: { agent: Pick<Agent, "status" | "last_seen_at" | "runtime_state"> }) {
  const { t } = useI18n();
  const mode = agent.runtime_state?.mode;
  return (
    <span className="grid gap-0.5">
      <span className="flex items-center gap-2">
        <StatusDot tone={agent.status === "online" ? "ok" : "off"} />
        {t.agents.status[agent.status]}
      </span>
      {agent.status === "offline" ? <RelativeTime value={agent.last_seen_at} className="text-xs text-fg-subtle" /> : null}
      {mode !== undefined && mode !== "block" ? (
        <span>
          <AgentMode mode={mode} />
        </span>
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
    <span className="grid min-w-0 gap-0.5">
      <span className="flex min-w-0 gap-1.5">
        <span className="truncate">{policy.policy_name}</span>
        <span className="shrink-0 text-fg-muted tnum">v{policy.version}</span>
      </span>
      {policy.rollout !== "full" || agent.policy_status !== "in_sync" ? (
        <span className="flex items-center gap-2 text-xs text-fg-subtle">
          {agent.policy_status !== "in_sync" ? <PolicyStatusBadge status={agent.policy_status} /> : null}
          {policy.rollout !== "full" ? t.agents.rollout[policy.rollout] : null}
        </span>
      ) : null}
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

/** Whether the daemon lets the agent block at all: in monitor mode nothing on the host is blocked, whatever the policy says. */
export function AgentMode({ mode }: { mode: string | undefined }) {
  const { t } = useI18n();
  if (mode === undefined) return <span className="text-fg-subtle">{t.agents.modeUnknown}</span>;
  const known = mode in t.agents.mode ? (mode as keyof Catalog["agents"]["mode"]) : undefined;
  if (known === "block") return <span>{t.agents.mode.block}</span>;
  return <Badge tone="warn">{known ? t.agents.mode[known] : mode}</Badge>;
}
