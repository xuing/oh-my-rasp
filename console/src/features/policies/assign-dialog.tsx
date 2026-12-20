import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "@/ui/toaster";
import { getPolicyOptions, listPoliciesOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { PolicyAssignment, PolicyAssignmentDraft, PolicyScope, PolicyScopeView, PolicySummary } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Segmented } from "@/ui/segmented";
import { Select } from "@/ui/select";
import { Notice } from "@/ui/states";
import { ChangePreview, useAssignmentChange } from "./assignment-change";
import { scopeName } from "./presentation";

/** Policies a scope may run: ones for all applications everywhere, and an application's own inside that application. */
export const assignableTo = (scope: PolicyScope) => (policy: PolicySummary) =>
  !policy.archived_at && policy.latest_version !== undefined && (!policy.application_id || policy.application_id === scope.application_id);

type Rollout = "full" | "canary";

export function AssignDialog({
  scope,
  current,
  open,
  onOpenChange,
}: {
  scope: PolicyScopeView;
  current?: PolicyAssignment;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <AssignForm scope={scope} current={current} close={() => onOpenChange(false)} />
    </Dialog>
  );
}

function AssignForm({ scope, current, close }: { scope: PolicyScopeView; current?: PolicyAssignment; close: () => void }) {
  const { t, fmt } = useI18n();
  const label = scopeName(t, scope);
  const policies = useQuery(listPoliciesOptions());
  const assignable = policies.data?.items.filter(assignableTo(scope)) ?? [];
  // A default is taken once, when its list first loads. After that a choice that disappears (a policy archived
  // elsewhere, a version that no longer has rules) empties its field and says so, rather than another taking its place.
  const [policyId, setPolicyId] = useState(current?.target?.policy_id);
  if (policyId === undefined && assignable[0]) setPolicyId(assignable[0].id);
  const chosen = assignable.find((policy) => policy.id === policyId);
  const policyGone = policyId !== undefined && policies.isSuccess && chosen === undefined;
  const detail = useQuery({ ...getPolicyOptions({ path: { policyID: chosen?.id ?? "" } }), enabled: Boolean(chosen) });
  const versions = detail.data?.versions.filter((version) => version.rule_count > 0) ?? [];
  const [versionChoice, setVersionChoice] = useState<number | undefined>(current?.target?.version);
  if (versionChoice === undefined && detail.isSuccess && versions[0]) setVersionChoice(versions[0].version);
  const version = versions.find((candidate) => candidate.version === versionChoice)?.version;
  const versionGone = versionChoice !== undefined && detail.isSuccess && version === undefined;
  const currentPercent = current?.canary_percent;
  const [rollout, setRollout] = useState<Rollout>(currentPercent !== undefined && currentPercent < 100 ? "canary" : "full");
  const [percentText, setPercentText] = useState(String(currentPercent !== undefined && currentPercent < 100 ? currentPercent : 10));
  const percent = Number(percentText);
  const percentValid = Number.isInteger(percent) && percent >= 1 && percent <= 99;

  const { kind, application_id, environment_id } = scope;
  const draft: PolicyAssignmentDraft | undefined =
    chosen && version !== undefined && (rollout === "full" || percentValid)
      ? {
          scope: { kind, application_id, environment_id },
          action: "assign",
          policy_id: chosen.id,
          version,
          canary_percent: rollout === "canary" ? percent : 100,
        }
      : undefined;
  const state = useAssignmentChange(draft, (assignment) => {
    const target = assignment.target;
    if (target) toast.success(t.policies.assignedToast(target.policy_name, target.version, label));
    close();
  });

  return (
    <DialogContent
      className="max-w-xl"
      title={t.policies.assignTitle(label)}
      busy={state.change.isPending}
      footer={
        <>
          <Button variant="ghost" onClick={close} disabled={state.change.isPending}>
            {t.common.cancel}
          </Button>
          <Button variant="primary" onClick={state.submit} disabled={!state.ready} pending={state.change.isPending}>
            {t.policies.assignAction}
          </Button>
        </>
      }
    >
      {policies.isSuccess && assignable.length === 0 ? (
        <Notice>{t.policies.noAssignable}</Notice>
      ) : (
        <div className="grid gap-4">
          <div className="grid gap-4 sm:grid-cols-[1fr_9rem]">
            <Field label={t.policies.policy} error={policyGone ? t.policies.assignPolicyGone : undefined}>
              {(control) => (
                <Select
                  {...control}
                  placeholder={t.common.choose}
                  value={chosen?.id ?? ""}
                  onValueChange={(value) => {
                    setPolicyId(value);
                    setVersionChoice(undefined);
                  }}
                  options={assignable.map((policy) => ({ value: policy.id, label: policy.name, hint: policy.application_name }))}
                />
              )}
            </Field>
            <Field label={t.policies.versionLabel} error={versionGone ? t.policies.assignVersionGone : undefined}>
              {(control) => (
                <Select
                  {...control}
                  placeholder={t.common.choose}
                  value={version === undefined ? "" : String(version)}
                  onValueChange={(value) => setVersionChoice(Number(value))}
                  options={versions.map((candidate) => ({
                    value: String(candidate.version),
                    label: `v${candidate.version}`,
                    hint: t.policies.ruleCount(candidate.rule_count, fmt.number(candidate.rule_count)),
                  }))}
                />
              )}
            </Field>
          </div>
          <Field
            label={t.policies.rollout}
            hint={rollout === "canary" ? t.policies.canaryHint : undefined}
            error={rollout === "canary" && !percentValid ? t.policies.canaryRange : undefined}
          >
            {(control) => (
              <div className="flex flex-wrap items-center gap-3">
                <Segmented
                  label={t.policies.rollout}
                  value={rollout}
                  onValueChange={setRollout}
                  options={[
                    { value: "full", label: t.policies.rolloutFullOption },
                    { value: "canary", label: t.policies.rolloutCanaryOption },
                  ]}
                />
                {rollout === "canary" ? (
                  <span className="flex items-center gap-2 text-sm text-fg-muted">
                    <Input
                      type="number"
                      inputMode="numeric"
                      min={1}
                      max={99}
                      step={1}
                      value={percentText}
                      onChange={(event) => setPercentText(event.target.value)}
                      aria-label={t.policies.canaryShare}
                      aria-describedby={control["aria-describedby"]}
                      aria-invalid={control["aria-invalid"]}
                      className="w-20 text-right tnum"
                    />
                    %
                  </span>
                ) : null}
              </div>
            )}
          </Field>
          <ChangePreview state={state} />
        </div>
      )}
    </DialogContent>
  );
}
