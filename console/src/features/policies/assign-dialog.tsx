import { useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "@/ui/toaster";
import { getPolicyOptions, listPoliciesOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { PolicyAssignmentDraft, PolicyRef, PolicyScope, PolicyScopeView, PolicySummary } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Segmented } from "@/ui/segmented";
import { Select } from "@/ui/select";
import { Notice } from "@/ui/states";
import { ChangePreview, useAssignmentChange } from "./assignment-change";
import { scopeName } from "./presentation";
import { FormFooter } from "@/ui/form-footer";

/** Policies a scope may run: ones for all applications everywhere, and an application's own inside that application. */
export const assignableTo = (scope: PolicyScope) => (policy: PolicySummary) =>
  !policy.archived_at && policy.latest_version !== undefined && (!policy.application_id || policy.application_id === scope.application_id);

type Rollout = "full" | "canary";

type AssignProps = {
  /** Where the policy may go. With one place there is nothing to choose; with several the person picks one. */
  scopes: readonly PolicyScopeView[];
  /** What the form starts from: what runs there now, or the policy the person came from. Nothing is guessed for them. */
  start: PolicyRef | undefined;
  /** The rollout under way in the one scope, when `start` is its own assignment. */
  canaryPercent?: number;
};

export function AssignDialog({ open, onOpenChange, ...assign }: AssignProps & { open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <AssignForm {...assign} close={() => onOpenChange(false)} />
    </Dialog>
  );
}

const scopeKey = (scope: PolicyScope) => [scope.kind, scope.application_id, scope.environment_id].filter(Boolean).join(":");

function AssignForm({ scopes, start, canaryPercent: currentPercent, close }: AssignProps & { close: () => void }) {
  const { t, fmt } = useI18n();
  const [place, setPlace] = useState(() => (scopes.length === 1 && scopes[0] ? scopeKey(scopes[0]) : undefined));
  const scope = scopes.find((candidate) => scopeKey(candidate) === place);
  const policies = useQuery(listPoliciesOptions());
  const assignable = policies.data?.items.filter(assignableTo(scope ?? { kind: "installation", application_id: scopes[0]?.application_id })) ?? [];
  // A choice that disappears (a policy archived elsewhere, a version that no longer has rules) empties its field and
  // says so, rather than another taking its place.
  const [policyId, setPolicyId] = useState(start?.policy_id);
  const chosen = assignable.find((policy) => policy.id === policyId);
  const policyGone = policyId !== undefined && policies.isSuccess && chosen === undefined;
  const detail = useQuery({ ...getPolicyOptions({ path: { policyID: chosen?.id ?? "" } }), enabled: Boolean(chosen) });
  const versions = detail.data?.versions.filter((version) => version.rule_count > 0) ?? [];
  // A policy chosen here starts at its latest version.
  const [versionChoice, setVersionChoice] = useState<number | undefined>(start?.version);
  if (versionChoice === undefined && detail.isSuccess && versions[0]) setVersionChoice(versions[0].version);
  const version = versions.find((candidate) => candidate.version === versionChoice)?.version;
  const versionGone = versionChoice !== undefined && detail.isSuccess && version === undefined;
  const [rollout, setRollout] = useState<Rollout>(currentPercent !== undefined && currentPercent < 100 ? "canary" : "full");
  const [percentText, setPercentText] = useState(String(currentPercent !== undefined && currentPercent < 100 ? currentPercent : 10));
  const percent = Number(percentText);
  const percentValid = Number.isInteger(percent) && percent >= 1 && percent <= 99;

  const draft: PolicyAssignmentDraft | undefined =
    scope && chosen && version !== undefined && (rollout === "full" || percentValid)
      ? {
          scope: { kind: scope.kind, application_id: scope.application_id, environment_id: scope.environment_id },
          action: "assign",
          policy_id: chosen.id,
          version,
          canary_percent: rollout === "canary" ? percent : 100,
        }
      : undefined;
  const state = useAssignmentChange(draft, (assignment) => {
    const target = assignment.target;
    if (target) toast.success(t.policies.assignedToast(target.policy_name, target.version, scopeName(t, assignment.scope)));
    close();
  });

  return (
    <DialogContent
      className="max-w-xl"
      title={scopes.length === 1 && scope ? t.policies.assignTitle(scopeName(t, scope)) : t.policies.assignPolicyTitle(start?.policy_name ?? "")}
      busy={state.change.isPending}
      footer={<FormFooter submit={t.policies.assignAction} onSubmit={state.submit} onCancel={close} pending={state.change.isPending} disabled={!state.ready} />}
    >
      {policies.isSuccess && assignable.length === 0 ? (
        <Notice>{t.policies.noAssignable}</Notice>
      ) : (
        <div className="grid gap-4">
          {scopes.length > 1 ? (
            <Field label={t.policies.assignWhere}>
              {(control) => (
                <Select
                  {...control}
                  placeholder={t.common.choose}
                  value={place ?? ""}
                  onValueChange={setPlace}
                  options={scopes.map((candidate) => ({ value: scopeKey(candidate), label: scopeName(t, candidate) }))}
                />
              )}
            </Field>
          ) : null}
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
          {draft ? <ChangePreview state={state} onPercent={(next) => setPercentText(String(next))} /> : null}
        </div>
      )}
    </DialogContent>
  );
}
