import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Eye, EyeOff, Pencil, Trash2 } from "lucide-react";
import { useState } from "react";
import { errorMessage } from "@/api/errors";
import { deleteAgentMutation, getAgentOptions, updateAgentMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Agent } from "@/api/gen/types.gen";
import { invalidateOperations } from "@/api/invalidate";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { useAppScope } from "@/shell/app-scope";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { ConfirmDialog, Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { DescriptionList } from "@/ui/page";
import { Sheet } from "@/ui/sheet";
import { ErrorState, Notice, Skeleton } from "@/ui/states";
import { Identifier } from "@/ui/text";
import { DateTime } from "@/ui/time";
import { toast } from "@/ui/toaster";
import { AgentStatus, agentQueries, PolicyStatusBadge } from "./presentation";

export function AgentSheet({ agentId, onClose }: { agentId: string | undefined; onClose: () => void }) {
  const { t } = useI18n();
  const [shown, setShown] = useState(agentId);
  if (agentId && agentId !== shown) setShown(agentId);
  const query = useQuery({ ...getAgentOptions({ path: { agentID: shown ?? "" } }), enabled: shown !== undefined });
  const agent = query.data;

  return (
    <Sheet
      open={agentId !== undefined}
      onOpenChange={(open) => !open && onClose()}
      title={agent?.display_name ?? t.instances.instance}
      description={agent?.alias ? agent.hostname : undefined}
      actions={agent ? <AgentActions agent={agent} onRemoved={onClose} /> : null}
    >
      {query.isError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} className="m-5" />
      ) : agent ? (
        <AgentDetail agent={agent} />
      ) : (
        <div className="grid gap-3 p-5">
          <Skeleton className="h-5 w-40" />
          <Skeleton className="h-40" />
        </div>
      )}
    </Sheet>
  );
}

function AgentDetail({ agent }: { agent: Agent }) {
  const { t, fmt } = useI18n();
  const { app } = useAppScope();
  const environment = app.environments.find((candidate) => candidate.id === agent.environment_id);
  const state = agent.runtime_state;
  const policy = agent.effective_policy;
  const misses = state?.hook_misses_count;
  const policyNote = { drift: t.instances.driftNote, refused: t.instances.refusedNote, unassigned: t.instances.unassignedNote }[
    agent.policy_status as "drift" | "refused" | "unassigned"
  ];
  const reported = agent.reported_status && agent.reported_status !== agent.status ? agent.reported_status : undefined;

  return (
    <div className="grid gap-6 p-5">
      {agent.ignored_at ? <Notice>{t.instances.ignoredNote}</Notice> : null}
      <DescriptionList
        items={[
          {
            label: t.instances.status,
            value: (
              <span className="grid gap-0.5">
                <AgentStatus agent={agent} />
                {reported ? <span className="text-xs text-fg-subtle">{t.instances.reportedStatus(reported)}</span> : null}
              </span>
            ),
          },
          { label: t.instances.lastSeen, value: <DateTime value={agent.last_seen_at} /> },
          { label: t.instances.environment, value: environment?.name ?? <Identifier value={agent.environment_id} /> },
          { label: t.instances.hostname, value: agent.hostname },
          {
            label: t.instances.version,
            value: (
              <span className="flex flex-wrap items-center gap-2">
                <span className="font-mono text-[13px]">{agent.version}</span>
                {agent.version_status !== "current" ? (
                  <Badge tone={agent.version_status === "outdated" ? "warn" : "outline"}>{t.agents.versionStatus[agent.version_status]}</Badge>
                ) : null}
              </span>
            ),
          },
          { label: t.instances.runtime, value: [agent.runtime, state?.java_version, state?.agent_line].filter(Boolean).join(" · ") },
          ...(state?.daemon_version ? [{ label: t.instances.daemon, value: <span className="font-mono text-[13px]">{state.daemon_version}</span> }] : []),
          { label: t.instances.registered, value: <DateTime value={agent.registered_at} /> },
          { label: "ID", value: <Identifier value={agent.id} /> },
        ]}
      />

      <section className="grid gap-3">
        <h3 className="text-sm font-medium">{t.instances.policy}</h3>
        {policyNote ? <Notice tone={agent.policy_status === "unassigned" ? "neutral" : "warn"}>{policyNote}</Notice> : null}
        <DescriptionList
          items={[
            {
              label: t.instances.effectivePolicy,
              value: policy ? (
                <span className="flex flex-wrap items-center gap-2">
                  {policy.policy_name} <span className="text-fg-subtle">v{policy.version}</span>
                  <Badge tone={policy.rollout === "full" ? "neutral" : "accent"}>{t.agents.rollout[policy.rollout]}</Badge>
                </span>
              ) : (
                <span className="text-fg-subtle">{t.agents.policyStatus.unassigned}</span>
              ),
            },
            {
              label: t.instances.installedPolicy,
              value: (
                <span className="flex flex-wrap items-center gap-2">
                  {state?.installed_policy_id ? (
                    <span>
                      <Identifier value={state.installed_policy_id} copy={false} />
                      {state.installed_policy_version ? ` · v${state.installed_policy_version}` : ""}
                    </span>
                  ) : null}
                  <PolicyStatusBadge status={agent.policy_status} />
                </span>
              ),
            },
            ...(state?.mode ? [{ label: t.instances.mode, value: state.mode }] : []),
            ...(state?.outside_request ? [{ label: t.instances.outsideRequest, value: state.outside_request }] : []),
            ...(misses !== undefined ? [{ label: t.instances.hookMisses, value: fmt.number(misses) }] : []),
          ]}
        />
      </section>
    </div>
  );
}

function AgentActions({ agent, onRemoved }: { agent: Agent; onRemoved: () => void }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const canManage = useMe().can("agents:manage");
  const [renaming, setRenaming] = useState(false);
  const [removing, setRemoving] = useState(false);
  const refresh = () => void invalidateOperations(queryClient, agentQueries);
  const update = useMutation({
    ...updateAgentMutation(),
    onSuccess: (_, variables) => {
      toast.success(variables.body.ignored === undefined ? t.instances.renamed : variables.body.ignored ? t.instances.ignoredDone : t.instances.unignoredDone);
      refresh();
    },
    onError: (error) => toast.error(errorMessage(error, t)),
  });
  const remove = useMutation({
    ...deleteAgentMutation(),
    onSuccess: () => {
      toast.success(t.instances.deleted(1));
      refresh();
      onRemoved();
    },
  });
  if (!canManage) return null;
  const path = { agentID: agent.id };

  return (
    <div className="flex items-center gap-1">
      <Button size="sm" variant="ghost" onClick={() => setRenaming(true)}>
        <Pencil />
        <span className="max-sm:sr-only">{t.instances.rename}</span>
      </Button>
      <Button
        size="sm"
        variant="ghost"
        pending={update.isPending && update.variables?.body.ignored !== undefined}
        onClick={() => update.mutate({ path, body: { ignored: !agent.ignored_at } })}
      >
        {agent.ignored_at ? <Eye /> : <EyeOff />}
        <span className="max-sm:sr-only">{agent.ignored_at ? t.instances.unignore : t.instances.ignore}</span>
      </Button>
      <Button size="sm" variant="ghost" onClick={() => setRemoving(true)} aria-label={t.instances.delete}>
        <Trash2 />
      </Button>
      <RenameDialog agent={agent} open={renaming} onOpenChange={setRenaming} />
      <ConfirmDialog
        open={removing}
        onOpenChange={setRemoving}
        title={t.instances.deleteTitle(1)}
        description={t.instances.deleteBody}
        confirmLabel={t.instances.delete}
        onConfirm={() => remove.mutateAsync({ path })}
      />
    </div>
  );
}

function RenameDialog({ agent, open, onOpenChange }: { agent: Agent; open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [alias, setAlias] = useState(agent.alias ?? "");
  const save = useMutation({
    ...updateAgentMutation(),
    onSuccess: () => {
      toast.success(t.instances.renamed);
      void invalidateOperations(queryClient, agentQueries);
      onOpenChange(false);
    },
  });
  const change = (next: boolean) => {
    if (next) setAlias(agent.alias ?? "");
    else save.reset();
    onOpenChange(next);
  };
  const submit = (event: React.FormEvent) => {
    event.preventDefault();
    if (!save.isPending) save.mutate({ path: { agentID: agent.id }, body: { alias: alias.trim() } });
  };

  return (
    <Dialog open={open} onOpenChange={change}>
      <DialogContent
        title={t.instances.rename}
        footer={
          <>
            <Button onClick={() => change(false)}>{t.common.cancel}</Button>
            <Button type="submit" form="rename-agent" variant="primary" pending={save.isPending}>
              {t.common.save}
            </Button>
          </>
        }
      >
        <form id="rename-agent" onSubmit={submit} className="grid gap-4">
          <Field label={t.instances.alias} hint={t.instances.aliasHint} error={save.isError ? errorMessage(save.error, t) : undefined}>
            {(control) => <Input {...control} value={alias} onChange={(event) => setAlias(event.target.value)} maxLength={80} placeholder={agent.hostname} />}
          </Field>
        </form>
      </DialogContent>
    </Dialog>
  );
}
