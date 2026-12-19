import type { Agent, AgentPolicyStatus } from "@/api/gen/types.gen";
import type { Operation } from "@/api/invalidate";
import { useI18n } from "@/i18n";
import { Badge, type BadgeTone, StatusDot } from "@/ui/badge";
import { RelativeTime } from "@/ui/time";

/** Operations whose results change when an instance is renamed, ignored or removed. */
export const agentQueries = ["listAgents", "getAgent", "listApplications"] as const satisfies readonly Operation[];

const policyTones: Record<AgentPolicyStatus, BadgeTone> = { in_sync: "neutral", drift: "warn", refused: "danger", unknown: "outline", unassigned: "outline" };

export function AgentStatus({ agent }: { agent: Pick<Agent, "status" | "last_seen_at"> }) {
  const { t } = useI18n();
  return (
    <span className="flex items-center gap-2 whitespace-nowrap">
      <StatusDot tone={agent.status === "online" ? "ok" : "off"} />
      {agent.status === "online" ? t.agents.status.online : <RelativeTime value={agent.last_seen_at} className="text-fg-muted" />}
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
