import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { AlertTriangle, Archive, ArchiveRestore, Copy, MoreHorizontal, Pencil, Plus, RotateCcw, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "@/ui/toaster";
import { getPolicyOptions, getPolicyVersionOptions, restorePolicyDefaultsMutation, updatePolicyMutation } from "@/api/gen/@tanstack/react-query.gen";
import { validatePolicyRules } from "@/api/gen/sdk.gen";
import type { Policy, PolicyVersion, RuleInput } from "@/api/gen/types.gen";
import { actorName } from "@/api/actor";
import { invalidateOperations } from "@/api/invalidate";
import { useMe } from "@/api/me";
import { postReadOptions } from "@/api/post-read";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { useDebounced } from "@/lib/use-debounced";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { Tooltip } from "@/ui/controls";
import { type Column, DataTable } from "@/ui/data-table";
import { ConfirmDialog } from "@/ui/dialog";
import { useDiscardGuard } from "@/ui/discard-guard";
import { Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from "@/ui/menu";
import { Page, PageHeader, Panel } from "@/ui/page";
import { SearchBox } from "@/ui/search-box";
import { Segmented } from "@/ui/segmented";
import { ErrorState, Notice, Skeleton } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { PolicyDetailsDialog } from "./policy-details-dialog";
import { OwnerLabel, policyQueries, rolloutText, RuleActionBadge, RuleSeverity, scopeName } from "./presentation";
import { RuleSheet, type RuleSheetMode } from "./rule-sheet";
import { RulesJson } from "./rules-json";
import { type DraftRule, diffRules, fromDraft, hasChanges, normalizeRule, type RuleDiff, ruleProblems, toDraft } from "./rules";
import { SaveVersionDialog } from "./save-version-dialog";

const route = getRouteApi("/_app/policies/$policyId");

export function PolicyPage() {
  const { policyId } = route.useParams();
  const policy = useQuery(getPolicyOptions({ path: { policyID: policyId } }));
  if (policy.isError) {
    return (
      <Page>
        <ErrorState error={policy.error} onRetry={() => void policy.refetch()} />
      </Page>
    );
  }
  if (!policy.data) {
    return (
      <Page>
        <Skeleton className="h-10 w-72" />
        <Skeleton className="h-96" />
      </Page>
    );
  }
  return <PolicyDetail policy={policy.data} key={policy.data.id} />;
}

function PolicyDetail({ policy }: { policy: Policy }) {
  const { t } = useI18n();
  const { can } = useMe();
  const queryClient = useQueryClient();
  const navigate = route.useNavigate();
  const { version: chosen } = route.useSearch();
  const latest = policy.versions[0]?.version;
  const selected = policy.versions.find((version) => version.version === chosen)?.version ?? latest;
  const version = useQuery({
    ...getPolicyVersionOptions({ path: { policyID: policy.id, version: selected ?? 0 } }),
    enabled: selected !== undefined,
    placeholderData: keepPreviousData,
  });
  const [draft, setDraft] = useState<{ base: PolicyVersion; rules: DraftRule[] } | null>(null);
  const [dialog, setDialog] = useState<"details" | "restore" | "archive" | null>(null);
  const editable = can("policies:manage") && !policy.archived_at;
  const shown = version.isPlaceholderData ? undefined : version.data;
  const select = (next: number) => void navigate({ search: { version: next === latest ? undefined : next }, replace: true });
  const refresh = () => invalidateOperations(queryClient, policyQueries);

  const restore = useAction(restorePolicyDefaultsMutation());
  const archive = useAction(updatePolicyMutation());

  return (
    <Page>
      <PageHeader
        breadcrumb={
          <Link to="/policies" className="hover:text-fg">
            {t.nav.policies}
          </Link>
        }
        title={
          <span className="flex min-w-0 items-center gap-2">
            <span className="truncate">{policy.name}</span>
            {policy.archived_at ? <Badge tone="outline">{t.policies.archivedBadge}</Badge> : null}
          </span>
        }
        description={
          <span className="flex flex-wrap gap-x-3 gap-y-1">
            <OwnerLabel policy={policy} />
            {policy.description ? <span className="text-fg-muted">{policy.description}</span> : null}
          </span>
        }
        actions={
          can("policies:manage") ? (
            <Menu>
              <MenuTrigger asChild>
                <Button variant="ghost" size="icon" aria-label={t.common.more}>
                  <MoreHorizontal />
                </Button>
              </MenuTrigger>
              <MenuContent>
                <MenuItem disabled={Boolean(policy.archived_at)} onSelect={() => setDialog("details")}>
                  <Pencil />
                  {t.policies.editDetails}
                </MenuItem>
                <MenuItem disabled={!editable || draft !== null} onSelect={() => setDialog("restore")}>
                  <RotateCcw />
                  {t.policies.restoreDefaults}
                </MenuItem>
                <MenuSeparator />
                {policy.archived_at ? (
                  <MenuItem onSelect={() => setDialog("archive")}>
                    <ArchiveRestore />
                    {t.policies.unarchive}
                  </MenuItem>
                ) : (
                  <MenuItem tone="danger" disabled={policy.assignment_count > 0} onSelect={() => setDialog("archive")} className="items-start">
                    <Archive className="mt-0.5" />
                    <span className="grid gap-0.5">
                      {t.policies.archive}
                      {policy.assignment_count > 0 ? <span className="max-w-56 text-xs font-normal text-fg-subtle">{t.policies.archiveBlocked}</span> : null}
                    </span>
                  </MenuItem>
                )}
              </MenuContent>
            </Menu>
          ) : null
        }
      />
      <div className="grid items-start gap-4 lg:grid-cols-[15rem_minmax(0,1fr)]">
        <VersionRail policy={policy} selected={selected} onSelect={select} disabled={draft !== null} />
        <div className="grid min-w-0 gap-4">
          {draft ? (
            <DraftEditor
              policy={policy}
              base={draft.base}
              rules={draft.rules}
              onChange={(rules) => setDraft({ ...draft, rules })}
              onDone={(saved) => {
                setDraft(null);
                if (saved !== undefined) select(saved);
              }}
            />
          ) : version.isError ? (
            <ErrorState error={version.error} onRetry={() => void version.refetch()} />
          ) : (
            <RulesView
              version={version.data}
              loading={version.isPending || version.isPlaceholderData}
              onEdit={editable && shown ? () => setDraft({ base: shown, rules: toDraft(shown.rules) }) : undefined}
            />
          )}
          <WhereItRuns policy={policy} />
        </div>
      </div>
      <PolicyDetailsDialog policy={policy} open={dialog === "details"} onOpenChange={(open) => setDialog(open ? "details" : null)} />
      <ConfirmDialog
        open={dialog === "restore"}
        onOpenChange={(open) => setDialog(open ? "restore" : null)}
        title={t.policies.restoreDefaultsTitle}
        description={t.policies.restoreDefaultsBody}
        confirmLabel={t.policies.restoreDefaults}
        tone="primary"
        onConfirm={async () => {
          const result = await restore.mutateAsync({ path: { policyID: policy.id } });
          toast.success(latest !== undefined && result.version <= latest ? t.policies.restoredSame(result.version) : t.policies.restoredNew(result.version));
          await refresh();
          select(result.version);
        }}
      />
      <ConfirmDialog
        open={dialog === "archive"}
        onOpenChange={(open) => setDialog(open ? "archive" : null)}
        title={policy.archived_at ? t.policies.unarchive : t.policies.archiveTitle(policy.name)}
        description={policy.archived_at ? policy.name : t.policies.archiveBody}
        confirmLabel={policy.archived_at ? t.policies.unarchive : t.policies.archive}
        tone={policy.archived_at ? "primary" : "danger"}
        errors={{ conflict: t.policies.archiveBlocked }}
        onConfirm={async () => {
          const next = !policy.archived_at;
          await archive.mutateAsync({ path: { policyID: policy.id }, body: { archived: next } });
          toast.success(next ? t.policies.archivedToast(policy.name) : t.policies.unarchivedToast(policy.name));
          await refresh();
        }}
      />
    </Page>
  );
}

function VersionRail({
  policy,
  selected,
  onSelect,
  disabled,
}: {
  policy: Policy;
  selected: number | undefined;
  onSelect: (version: number) => void;
  disabled: boolean;
}) {
  const { t, fmt } = useI18n();
  const latest = policy.versions[0]?.version;
  return (
    <Panel title={t.policies.versions} flush className="lg:sticky lg:top-4">
      <ol className="grid max-h-[28rem] gap-0.5 overflow-y-auto p-1.5 max-lg:max-h-52">
        {policy.versions.map((version) => (
          <li key={version.version}>
            <button
              type="button"
              disabled={disabled}
              aria-current={version.version === selected ? "true" : undefined}
              onClick={() => onSelect(version.version)}
              className={cn(
                "grid w-full gap-0.5 rounded-md px-2.5 py-2 text-left text-sm transition-colors",
                "hover:bg-surface-2 focus-visible:ring-2 focus-visible:ring-ring/40 focus-visible:outline-none disabled:pointer-events-none disabled:opacity-60",
                "aria-[current]:bg-surface-3",
              )}
            >
              <span className="flex items-center gap-2">
                <span className="font-medium tnum">v{version.version}</span>
                {version.version === latest ? <Badge tone="accent">{t.policies.latest}</Badge> : null}
                <span className="ml-auto text-xs text-fg-subtle">{t.policies.ruleCount(version.rule_count, fmt.number(version.rule_count))}</span>
              </span>
              {version.note ? <span className="truncate text-xs text-fg-muted">{version.note}</span> : null}
              <span className="truncate text-xs text-fg-subtle">
                <RelativeTime value={version.created_at} />
                {version.created_by ? ` · ${t.policies.by(actorName(version.created_by, t.common.unknown))}` : null}
              </span>
            </button>
          </li>
        ))}
      </ol>
    </Panel>
  );
}

function ruleColumns(t: ReturnType<typeof useI18n>["t"]): Column<RuleInput>[] {
  return [
    {
      id: "rule",
      header: t.policies.rule,
      cell: (rule) => (
        <span className="grid min-w-0">
          <span className="truncate font-medium">{rule.name}</span>
          {rule.tags?.length ? <span className="truncate text-xs text-fg-subtle">{rule.tags.join(", ")}</span> : null}
        </span>
      ),
    },
    {
      id: "hook",
      header: t.policies.hook,
      className: "w-28",
      hideBelow: "sm",
      cell: (rule) => <code className="truncate font-mono text-[13px]">{rule.hook}</code>,
    },
    {
      id: "algorithm",
      header: t.policies.algorithm,
      className: "w-44",
      hideBelow: "lg",
      cell: (rule) =>
        rule.algorithm ? (
          <code className="block truncate font-mono text-[13px]">{rule.algorithm}</code>
        ) : (
          <span className="text-fg-subtle">{t.policies.anyAlgorithm}</span>
        ),
    },
    { id: "action", header: t.policies.action, className: "w-24", cell: (rule) => <RuleActionBadge action={rule.action} /> },
    { id: "severity", header: t.policies.severity, className: "w-28", hideBelow: "md", cell: (rule) => <RuleSeverity severity={rule.severity} /> },
    {
      id: "type",
      header: t.policies.type,
      className: "w-28",
      hideBelow: "xl",
      cell: (rule) => <span className="text-fg-muted">{t.policies.ruleType[rule.type ?? "builtin"]}</span>,
    },
  ];
}

const matchesRule = (rule: RuleInput, query: string) =>
  [rule.name, rule.hook, rule.algorithm ?? "", rule.expression, ...(rule.tags ?? [])].some((text) => text.toLowerCase().includes(query));

function RulesView({ version, loading, onEdit }: { version: PolicyVersion | undefined; loading: boolean; onEdit?: () => void }) {
  const { t } = useI18n();
  const [query, setQuery] = useState("");
  const [viewing, setViewing] = useState<RuleInput | null>(null);
  const needle = query.trim().toLowerCase();
  const rules = useMemo(() => version?.rules.map(normalizeRule), [version]);
  const rows = rules?.filter((rule) => !needle || matchesRule(rule, needle));
  return (
    <Panel
      title={version ? t.policies.version(version.version) : t.policies.versions}
      description={version?.note}
      flush
      actions={
        <>
          <SearchBox value={query} onCommit={setQuery} placeholder={t.policies.filterRules} className="w-52 max-sm:w-full" />
          {onEdit ? (
            <Button size="sm" variant="primary" onClick={onEdit}>
              <Pencil />
              {t.policies.editRules}
            </Button>
          ) : null}
        </>
      }
    >
      <DataTable
        label={t.policies.versions}
        columns={ruleColumns(t)}
        rows={loading ? undefined : rows}
        loading={loading}
        getRowId={(rule) => rule.id ?? rule.name}
        onRowClick={setViewing}
        empty={needle ? t.policies.noMatch : t.policies.noRules}
      />
      <RuleSheet mode={viewing ? { kind: "view", rule: viewing } : null} onClose={() => setViewing(null)} onApply={() => setViewing(null)} />
    </Panel>
  );
}

function ChangeSummary({ diff }: { diff: RuleDiff }) {
  const { t } = useI18n();
  if (!hasChanges(diff)) return <span className="text-fg-subtle">{t.policies.noChanges}</span>;
  const parts = [
    diff.added && t.policies.added(diff.added),
    diff.removed && t.policies.removed(diff.removed),
    diff.changed && t.policies.changed(diff.changed),
    diff.reordered && t.policies.reordered,
  ];
  return <span>{parts.filter(Boolean).join(" · ")}</span>;
}

const newKey = () => crypto.randomUUID();

function DraftEditor({
  policy,
  base,
  rules,
  onChange,
  onDone,
}: {
  policy: Policy;
  base: PolicyVersion;
  rules: DraftRule[];
  onChange: (rules: DraftRule[]) => void;
  onDone: (savedVersion?: number) => void;
}) {
  const { t } = useI18n();
  const { can } = useMe();
  const [view, setView] = useState<"table" | "json">("table");
  const [sheet, setSheet] = useState<{ mode: RuleSheetMode; index?: number } | null>(null);
  const [saving, setSaving] = useState(false);
  const inputs = fromDraft(rules);
  const diff = diffRules(base.rules, inputs);
  const dirty = hasChanges(diff);

  const debounced = useDebounced(inputs, 400);
  const validation = useQuery({
    ...postReadOptions("validatePolicyRules", validatePolicyRules, { rules: debounced.value }),
    enabled: can("policies:evaluate") && debounced.value.length > 0,
    placeholderData: keepPreviousData,
  });
  const problems = debounced.settled && validation.data ? ruleProblems(validation.data.problems) : [];
  const problemsFor = (index: number) => problems.filter((problem) => problem.index === index);
  const indexOf = new Map(rules.map((entry, index) => [entry.key, index]));
  const checking = !debounced.settled || validation.isFetching;

  const guard = useDiscardGuard(dirty && !saving, t.policies.leaveBody);

  const replace = (index: number, rule: RuleInput) => onChange(rules.map((entry, position) => (position === index ? { ...entry, rule } : entry)));
  const remove = (index: number) => onChange(rules.filter((_, position) => position !== index));
  const duplicate = (index: number) => {
    const source = rules[index];
    if (!source) return;
    const { id: _id, ...copy } = source.rule;
    onChange([...rules.slice(0, index + 1), { key: newKey(), rule: { ...copy, name: `${copy.name} ${t.policies.copySuffix}` } }, ...rules.slice(index + 1)]);
  };

  const columns: Column<DraftRule>[] = [
    ...ruleColumns(t).map((column) => ({
      ...column,
      cell: (entry: DraftRule) =>
        column.id === "rule" ? (
          <span className="flex min-w-0 items-center gap-2">
            {problemsFor(indexOf.get(entry.key) ?? -1).length > 0 ? (
              <Tooltip content={t.policies.ruleProblem}>
                <AlertTriangle aria-label={t.policies.ruleProblem} className="size-4 shrink-0 text-danger-text" />
              </Tooltip>
            ) : null}
            {column.cell(entry.rule)}
          </span>
        ) : (
          column.cell(entry.rule)
        ),
    })),
    {
      id: "menu",
      header: <span className="sr-only">{t.common.more}</span>,
      className: "w-12",
      cell: (entry) => {
        const index = indexOf.get(entry.key) ?? -1;
        return (
          <Menu>
            <MenuTrigger asChild>
              <Button variant="ghost" size="icon-sm" aria-label={`${t.common.more}: ${entry.rule.name}`}>
                <MoreHorizontal />
              </Button>
            </MenuTrigger>
            <MenuContent>
              <MenuItem onSelect={() => setSheet({ mode: { kind: "edit", rule: entry.rule, problems: problemsFor(index) }, index })}>
                <Pencil />
                {t.policies.edit}
              </MenuItem>
              <MenuItem onSelect={() => duplicate(index)}>
                <Copy />
                {t.policies.duplicate}
              </MenuItem>
              <MenuItem tone="danger" onSelect={() => remove(index)}>
                <Trash2 />
                {t.policies.delete}
              </MenuItem>
            </MenuContent>
          </Menu>
        );
      },
    },
  ];

  return (
    <Panel
      flush
      title={t.policies.draftOf(base.version)}
      description={<ChangeSummary diff={diff} />}
      actions={
        <>
          <Button size="sm" variant="ghost" onClick={() => guard.confirm(() => onDone())}>
            {t.policies.discard}
          </Button>
          <Button size="sm" variant="primary" disabled={!dirty || checking || problems.length > 0 || rules.length === 0} onClick={() => setSaving(true)}>
            {t.policies.saveVersion}
          </Button>
        </>
      }
    >
      <div className="flex flex-wrap items-center gap-3 border-b px-4 py-2.5">
        <Segmented
          label={t.policies.versions}
          value={view}
          onValueChange={setView}
          options={[
            { value: "table", label: t.policies.viewTable },
            { value: "json", label: t.policies.viewJson },
          ]}
        />
        {view === "table" ? (
          <Button size="sm" onClick={() => setSheet({ mode: { kind: "new" } })}>
            <Plus />
            {t.policies.addRule}
          </Button>
        ) : null}
        <p aria-live="polite" className="ml-auto text-xs">
          {checking ? (
            <span className="text-fg-muted">{t.policies.checking}</span>
          ) : problems.length > 0 ? (
            <span className="text-danger-text">{t.policies.problemCount(problems.length)}</span>
          ) : validation.isSuccess ? (
            <span className="text-accent-text">{t.policies.allValid}</span>
          ) : null}
        </p>
      </div>
      {validation.isError ? (
        <Notice tone="danger" className="m-4">
          {t.errors.unexpected}
        </Notice>
      ) : null}
      {view === "table" ? (
        <DataTable
          label={t.policies.draftOf(base.version)}
          columns={columns}
          rows={rules}
          getRowId={(entry) => entry.key}
          onRowClick={(entry) => {
            const index = indexOf.get(entry.key) ?? -1;
            setSheet({ mode: { kind: "edit", rule: entry.rule, problems: problemsFor(index) }, index });
          }}
          empty={t.policies.noRules}
        />
      ) : (
        <RulesJson
          rules={inputs}
          problems={problems}
          onApply={(next) => {
            const byId = new Map(rules.map((entry) => [entry.rule.id, entry.key]));
            onChange(next.map((rule) => ({ key: (rule.id && byId.get(rule.id)) || newKey(), rule })));
            toast.success(t.policies.jsonApplied);
          }}
        />
      )}
      <RuleSheet
        mode={sheet?.mode ?? null}
        onClose={() => setSheet(null)}
        onApply={(rule) => {
          if (sheet?.index !== undefined) replace(sheet.index, rule);
          else onChange([...rules, { key: newKey(), rule }]);
          setSheet(null);
        }}
      />
      <SaveVersionDialog open={saving} onOpenChange={setSaving} policy={policy} rules={inputs} diff={diff} onSaved={(saved) => onDone(saved)} />
      {guard.dialog}
    </Panel>
  );
}

function WhereItRuns({ policy }: { policy: Policy }) {
  const { t } = useI18n();
  return (
    <Panel title={t.policies.whereItRuns}>
      {policy.assignments.length === 0 ? (
        <p className="text-sm text-fg-muted">{t.policies.notAssigned}</p>
      ) : (
        <ul className="grid gap-2">
          {policy.assignments.map((assignment) => (
            <li key={assignment.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 text-sm">
              <span className="font-medium">{scopeName(t, assignment.scope)}</span>
              {assignment.target ? <span className="text-fg-muted tnum">v{assignment.target.version}</span> : null}
              <span className="text-fg-muted">{rolloutText(t, assignment)}</span>
              {assignment.scope.application_id ? (
                <Link
                  to="/apps/$appId/protection"
                  params={{ appId: assignment.scope.application_id }}
                  search={{ env: assignment.scope.environment_id }}
                  className="ml-auto text-xs text-fg-muted hover:text-accent-text hover:underline"
                >
                  {t.policies.openProtection}
                </Link>
              ) : null}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}
