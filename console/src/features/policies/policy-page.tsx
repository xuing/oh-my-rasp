import { useLastShown } from "@/ui/overlay";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { getRouteApi, Link } from "@tanstack/react-router";
import { AlertTriangle, Archive, ArchiveRestore, Copy, GitCompare, ListChecks, MoreHorizontal, Pencil, Plus, RotateCcw, Search, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { toast } from "@/ui/toaster";
import { getPolicyOptions, getPolicyVersionOptions, restorePolicyDefaultsMutation, updatePolicyMutation } from "@/api/gen/@tanstack/react-query.gen";
import { validatePolicyRules } from "@/api/gen/sdk.gen";
import type { FieldError, Policy, PolicyAlgorithm, PolicyScopeView, PolicyVersion, RuleInput } from "@/api/gen/types.gen";
import { actorName } from "@/api/actor";
import { useApplications, useMe } from "@/api/me";
import { postReadOptions } from "@/api/post-read";
import { useAction } from "@/api/use-action";
import { fieldMessage } from "@/api/errors";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { cn } from "@/lib/cn";
import { useDebounced } from "@/lib/use-debounced";
import { Badge } from "@/ui/badge";
import { Button, IconButton } from "@/ui/button";
import { Tooltip } from "@/ui/controls";
import { type Column, DataTable, useSelection } from "@/ui/data-table";
import { ConfirmDialog } from "@/ui/dialog";
import { useDiscardGuard } from "@/ui/discard-guard";
import { Menu, MenuContent, MenuItem, MenuSeparator, MenuTrigger } from "@/ui/menu";
import { Page, PageHeader, Panel } from "@/ui/page";
import { SearchBox } from "@/ui/search-box";
import { Segmented } from "@/ui/segmented";
import { ErrorState, Notice, Skeleton } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { findAlgorithm, useAlgorithms } from "./algorithms";
import { AssignDialog } from "./assign-dialog";
import { runningUnder, together } from "./coverage";
import { RunningPolicy, useCoverage } from "./running-policy";
import { PolicyDetailsDialog } from "./policy-details-dialog";
import { describeChanges, OwnerLabel, rolloutText, RuleActionBadge, RuleSeverity, scopeName } from "./presentation";
import { VersionChanges } from "./rule-changes";
import { RuleSheet, type RuleSheetMode } from "./rule-sheet";
import { RulesJson } from "./rules-json";
import {
  type DraftRule,
  diffRules,
  formatRules,
  fromDraft,
  hasChanges,
  maxRules,
  normalizeRule,
  type ParsedRules,
  parseRules,
  type RuleDiff,
  type RuleProblem,
  type ruleActions,
  splitProblems,
  toDraft,
} from "./rules";
import { SaveVersionDialog } from "./save-version-dialog";
import { linkClass } from "@/ui/text";

const route = getRouteApi("/_app/policies/$policyId");

export function PolicyPage() {
  const { policyId } = route.useParams();
  const policy = useQuery(getPolicyOptions({ path: { policyID: policyId } }));
  if (policy.isLoadingError) {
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
  return <PolicyDetail policy={policy.data} fetchedAt={policy.dataUpdatedAt} key={policy.data.id} />;
}

function PolicyDetail({ policy, fetchedAt }: { policy: Policy; fetchedAt: number }) {
  const { t } = useI18n();
  const { may } = useMe();
  const navigate = route.useNavigate();
  const { version: chosen } = route.useSearch();
  const latest = policy.versions[0]?.version;
  const selected = policy.versions.find((version) => version.version === chosen)?.version ?? latest;
  const version = useQuery({
    ...getPolicyVersionOptions({ path: { policyID: policy.id, version: selected ?? 0 } }),
    enabled: selected !== undefined,
    placeholderData: keepPreviousData,
  });
  // A draft is made against the latest version there was when editing began (`basedOnLatest`): if another is created
  // meanwhile, the save is refused rather than silently replacing it.
  const [draft, setDraft] = useState<{ base: PolicyVersion; basedOnLatest: number; rules: DraftRule[] } | null>(null);
  const [dialog, setDialog] = useState<"details" | "restore" | "archive" | null>(null);
  const [restoreAction, setRestoreAction] = useState<"block" | "log">("block");
  const editable = may("createPolicyVersion") && !policy.archived_at;
  const shown = version.isPlaceholderData ? undefined : version.data;
  const select = (next: number) => navigate({ search: (previous) => ({ ...previous, version: next === latest ? undefined : next }), replace: true });

  const restore = useAction(restorePolicyDefaultsMutation(), "inline");
  const archive = useAction(updatePolicyMutation(), "inline");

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
          may("updatePolicy") ? (
            <Menu>
              <MenuTrigger asChild>
                <IconButton size="icon" label={t.common.more}>
                  <MoreHorizontal />
                </IconButton>
              </MenuTrigger>
              <MenuContent>
                <MenuItem disabled={Boolean(policy.archived_at)} onSelect={() => setDialog("details")}>
                  <Pencil />
                  {t.policies.editDetails}
                </MenuItem>
                {may("restorePolicyDefaults") ? (
                  <MenuItem disabled={Boolean(policy.archived_at) || draft !== null} onSelect={() => setDialog("restore")}>
                    <RotateCcw />
                    {t.policies.restoreDefaults}
                  </MenuItem>
                ) : null}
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
              basedOnLatest={draft.basedOnLatest}
              rules={draft.rules}
              onChange={(rules) => setDraft({ ...draft, rules })}
              onDone={(saved) => {
                setDraft(null);
                if (saved !== undefined) return select(saved);
              }}
            />
          ) : version.isLoadingError ? (
            <ErrorState error={version.error} onRetry={() => void version.refetch()} />
          ) : (
            <RulesView
              version={version.data}
              previous={policy.versions[policy.versions.findIndex((candidate) => candidate.version === selected) + 1]?.version}
              loading={version.isPending || version.isPlaceholderData}
              onEdit={editable && shown ? () => setDraft({ base: shown, basedOnLatest: policy.latest_version ?? 0, rules: toDraft(shown.rules) }) : undefined}
            />
          )}
          <WhereItRuns policy={policy} version={selected} />
        </div>
      </div>
      <PolicyDetailsDialog policy={policy} fetchedAt={fetchedAt} open={dialog === "details"} onOpenChange={(open) => setDialog(open ? "details" : null)} />
      <ConfirmDialog
        open={dialog === "restore"}
        onOpenChange={(open) => setDialog(open ? "restore" : null)}
        title={t.policies.restoreDefaultsTitle}
        description={t.policies.restoreDefaultsBody}
        confirmLabel={t.policies.restoreDefaults}
        tone="primary"
        onConfirm={async () => {
          const result = await restore.runAsync({
            path: { policyID: policy.id },
            body: { based_on_latest: policy.latest_version ?? 0, action: restoreAction },
          });
          toast.success(latest !== undefined && result.version <= latest ? t.policies.restoredSame(result.version) : t.policies.restoredNew(result.version));
          select(result.version);
        }}
      >
        <DefaultRulesAction value={restoreAction} onChange={setRestoreAction} />
      </ConfirmDialog>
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
          await archive.runAsync({ path: { policyID: policy.id }, body: { archived: next, expected_revision: policy.revision } });
          toast.success(next ? t.policies.archivedToast(policy.name) : t.policies.unarchivedToast(policy.name));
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

function ruleColumns(t: Catalog, hooks: readonly PolicyAlgorithm[]): Column<RuleInput>[] {
  return [
    {
      id: "rule",
      header: t.policies.rule,
      primary: true,
      cell: (rule) => {
        const about = rule.description || findAlgorithm(hooks, rule.hook, rule.algorithm)?.description || rule.tags?.join(", ");
        return (
          <span className="grid min-w-0">
            <span className="truncate font-medium">{rule.name}</span>
            {about ? <span className="truncate text-xs text-fg-subtle">{about}</span> : null}
          </span>
        );
      },
    },
    { id: "action", header: t.policies.action, width: 6, rank: 1, cell: (rule) => <RuleActionBadge action={rule.action} /> },
    { id: "severity", header: t.policies.severity, width: 7.5, rank: 1, cell: (rule) => <RuleSeverity severity={rule.severity} /> },
    {
      id: "hook",
      header: t.policies.hook,
      width: 9.5,
      rank: 2,
      cell: (rule) => <code className="truncate font-mono text-[13px]">{rule.hook}</code>,
    },
    {
      id: "type",
      header: t.policies.type,
      width: 8,
      rank: 3,
      cell: (rule) => <span className="text-fg-muted">{t.policies.ruleType[rule.type ?? "builtin"]}</span>,
    },
  ];
}

const matchesRule = (rule: RuleInput, query: string) =>
  [rule.name, rule.hook, rule.algorithm, rule.description, rule.expression, ...(rule.tags ?? [])].some((text) => text?.toLowerCase().includes(query));

function RulesView({
  version,
  previous,
  loading,
  onEdit,
}: {
  version: PolicyVersion | undefined;
  /** The version before this one, which it can be compared with. */
  previous: number | undefined;
  loading: boolean;
  onEdit?: () => void;
}) {
  const { t } = useI18n();
  const hooks = useAlgorithms();
  const [comparing, setComparing] = useState(false);
  const navigate = route.useNavigate();
  const { q = "", rule: open } = route.useSearch();
  const setSearch = (patch: { q?: string; rule?: string }) =>
    navigate({ search: (previous) => ({ ...previous, ...patch }), replace: true, resetScroll: false });
  const needle = q.trim().toLowerCase();
  const rules = useMemo(() => version?.rules.map(normalizeRule), [version]);
  const rows = rules?.filter((rule) => !needle || matchesRule(rule, needle));
  const viewing = open === undefined ? undefined : rules?.find((rule) => rule.id === open);
  return (
    <Panel
      title={version ? t.policies.version(version.version) : t.policies.versions}
      description={version?.note}
      flush
      actions={
        <>
          <SearchBox value={q} onCommit={(next) => setSearch({ q: next || undefined })} label={t.policies.filterRules} className="w-52 max-sm:w-full" />
          {previous !== undefined ? (
            <Button size="sm" variant="ghost" aria-expanded={comparing} onClick={() => setComparing((shown) => !shown)}>
              <GitCompare />
              {t.policies.changesSince(previous)}
            </Button>
          ) : null}
          {onEdit ? (
            <Button size="sm" variant="primary" onClick={onEdit}>
              <Pencil />
              {t.policies.editRules}
            </Button>
          ) : null}
        </>
      }
    >
      {comparing && version && previous !== undefined && !loading ? (
        <div className="border-b px-4 py-3">
          <VersionChanges policyId={version.policy_id} from={previous} to={version.version} />
        </div>
      ) : null}
      <DataTable
        label={t.policies.rules}
        columns={ruleColumns(t, hooks)}
        rows={loading ? undefined : rows}
        loading={loading}
        getRowId={(rule) => rule.id ?? rule.name}
        rowLink={(rule) => ({ to: ".", search: (previous) => ({ ...previous, rule: rule.id }) })}
        empty={{ icon: needle ? Search : ListChecks, title: needle ? t.policies.noMatch : t.policies.noRules }}
      />
      <RuleSheet
        mode={viewing ? { kind: "view", rule: viewing } : null}
        onClose={() => setSearch({ rule: undefined })}
        onApply={() => setSearch({ rule: undefined })}
      />
    </Panel>
  );
}

/** Whether the default rules start by blocking or by watching. */
function DefaultRulesAction({ value, onChange }: { value: "block" | "log"; onChange: (value: "block" | "log") => void }) {
  const { t } = useI18n();
  return (
    <div className="grid justify-items-start gap-1.5">
      <Segmented
        label={t.policies.startFrom}
        value={value}
        onValueChange={onChange}
        options={[
          { value: "block", label: t.policies.startBlock },
          { value: "log", label: t.policies.startLog },
        ]}
      />
      <p className="text-xs text-fg-muted">{t.policies.startHint[value]}</p>
    </div>
  );
}

function ChangeSummary({ diff }: { diff: RuleDiff }) {
  const { t } = useI18n();
  return hasChanges(diff) ? <span>{describeChanges(t, diff)}</span> : <span className="text-fg-subtle">{t.policies.noChanges}</span>;
}

let newKeys = 0;
/** The table row of a rule the server has not given an id yet. */
const newKey = () => `new-${++newKeys}`;

/**
 * Where the draft stands with the server's rule check. Save is offered from valid, or from unchecked when the reader
 * cannot evaluate rules (the save itself is checked); never while the JSON view holds text that does not parse.
 */
type Verdict =
  | { kind: "empty" }
  | { kind: "unparsed" }
  | { kind: "unchecked" }
  | { kind: "checking" }
  | { kind: "failed" }
  | { kind: "problems"; byRule: RuleProblem[]; overall: FieldError[] }
  | { kind: "valid" };

function DraftEditor({
  policy,
  base,
  basedOnLatest,
  rules,
  onChange,
  onDone,
}: {
  policy: Policy;
  base: PolicyVersion;
  basedOnLatest: number;
  rules: DraftRule[];
  onChange: (rules: DraftRule[]) => void;
  onDone: (savedVersion?: number) => unknown;
}) {
  const { t } = useI18n();
  const { may } = useMe();
  const evaluates = may("validatePolicyRules");
  // The JSON view's text while it is open, read once per edit; the table view shows the draft itself.
  const [json, setJson] = useState<{ text: string; parsed: ParsedRules } | null>(null);
  const [discardingJson, setDiscardingJson] = useState(false);
  const [sheet, setSheet] = useState<{ mode: RuleSheetMode; index?: number } | null>(null);
  const [saving, setSaving] = useState(false);
  const hooks = useAlgorithms();
  const [filter, setFilter] = useState("");
  const needle = filter.trim().toLowerCase();
  const rows = rules.filter((entry) => !needle || matchesRule(entry.rule, needle));
  const { selection, ids, clear } = useSelection(rows, (entry) => entry.key, maxRules, needle);
  const setAction = (action: (typeof ruleActions)[number]) =>
    onChange(rules.map((entry) => (ids.includes(entry.key) ? { ...entry, rule: { ...entry.rule, action } } : entry)));
  const inputs = fromDraft(rules);
  const diff = diffRules(base.rules, inputs);
  const dirty = hasChanges(diff);
  const unparsed = json !== null && "error" in json.parsed;

  const debounced = useDebounced(inputs, 400);
  const validation = useQuery({
    ...postReadOptions("validatePolicyRules", validatePolicyRules, { rules: debounced.value }),
    enabled: evaluates && debounced.value.length > 0,
    // A draft's verdict does not age: it is checked again only when a write invalidates it or the operator retries.
    staleTime: Infinity,
  });
  // Only the latest check of this exact draft counts (the query key is the draft). One still out is checking, and one
  // that failed or cannot run (offline) has failed, even when an earlier check of the same draft passed: the answer
  // TanStack keeps from that check is not this one's.
  const verdict: Verdict = unparsed
    ? { kind: "unparsed" }
    : rules.length === 0
      ? { kind: "empty" }
      : !evaluates
        ? { kind: "unchecked" }
        : !debounced.settled || validation.isFetching
          ? { kind: "checking" }
          : validation.isError || validation.isPaused
            ? { kind: "failed" }
            : validation.data
              ? checked(splitProblems(validation.data))
              : { kind: "checking" };
  const problems = verdict.kind === "problems" ? verdict : { byRule: [], overall: [] };
  const problemsFor = (index: number) => problems.byRule.filter((problem) => problem.index === index);
  const indexOf = new Map(rules.map((entry, index) => [entry.key, index]));
  const canSave = dirty && (verdict.kind === "valid" || verdict.kind === "unchecked");

  const guard = useDiscardGuard(dirty || unparsed, { description: t.policies.leaveBody });

  const replace = (index: number, rule: RuleInput) => onChange(rules.map((entry, position) => (position === index ? { ...entry, rule } : entry)));
  const remove = (index: number) => onChange(rules.filter((_, position) => position !== index));
  const duplicate = (index: number) => {
    const source = rules[index];
    if (!source) return;
    const { id: _id, ...copy } = source.rule;
    onChange([...rules.slice(0, index + 1), { key: newKey(), rule: { ...copy, name: `${copy.name} ${t.policies.copySuffix}` } }, ...rules.slice(index + 1)]);
  };
  const editJson = (text: string) => {
    const next = parseRules(text);
    setJson({ text, parsed: next });
    if ("error" in next) return;
    // A rule keeps its table row by id; a second copy of one id is a new row.
    const byId = new Map(rules.map((entry) => [entry.rule.id, entry.key]));
    const used = new Set<string>();
    onChange(
      next.rules.map((rule) => {
        const kept = rule.id === undefined ? undefined : byId.get(rule.id);
        const key = kept !== undefined && !used.has(kept) ? kept : newKey();
        used.add(key);
        return { key, rule };
      }),
    );
  };
  const showView = (view: "table" | "json") => {
    if (view === "json") setJson({ text: formatRules(inputs), parsed: { rules: inputs } });
    else if (unparsed) setDiscardingJson(true);
    else setJson(null);
  };

  const columns: Column<DraftRule>[] = [
    ...ruleColumns(t, hooks).map((column) => ({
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
      action: true,
      width: 3.5,
      cell: (entry) => {
        const index = indexOf.get(entry.key) ?? -1;
        return (
          <Menu>
            <MenuTrigger asChild>
              <IconButton label={t.common.actionsFor(entry.rule.name)}>
                <MoreHorizontal />
              </IconButton>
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
          <Button size="sm" variant="primary" disabled={!canSave} onClick={() => setSaving(true)}>
            {t.policies.saveVersion}
          </Button>
        </>
      }
    >
      <div className="flex flex-wrap items-center gap-3 border-b px-4 py-2.5">
        <Segmented
          label={t.policies.editAs}
          value={json === null ? "table" : "json"}
          onValueChange={showView}
          options={[
            { value: "table", label: t.policies.viewTable },
            { value: "json", label: t.policies.viewJson },
          ]}
        />
        {json === null ? (
          <Button size="sm" onClick={() => setSheet({ mode: { kind: "new" } })}>
            <Plus />
            {t.policies.addRule}
          </Button>
        ) : null}
        {json === null ? <SearchBox value={filter} onCommit={setFilter} label={t.policies.filterRules} className="w-52 max-sm:w-full" /> : null}
        <div className="ml-auto flex items-center gap-2 text-xs">
          <p aria-live="polite">
            <VerdictText verdict={verdict} />
          </p>
          {verdict.kind === "failed" ? (
            <Button size="sm" variant="ghost" onClick={() => void validation.refetch()}>
              {t.common.retry}
            </Button>
          ) : null}
        </div>
      </div>
      {json === null ? (
        <>
          {problems.overall.length > 0 ? (
            <Notice tone="danger" className="m-4">
              {problems.overall.map((problem) => (
                <p key={`${problem.path}:${problem.code}`}>
                  <span className="font-medium">{t.policies.wholeSet}</span> {fieldMessage(t, problem)}
                </p>
              ))}
            </Notice>
          ) : null}
          {ids.length > 0 ? (
            <div className="flex flex-wrap items-center gap-2 border-b bg-surface-2 px-4 py-2 text-sm">
              <span className="mr-1 text-fg-muted">{t.common.selected(ids.length)}</span>
              {(["block", "log"] as const).map((action) => (
                <Button key={action} size="sm" onClick={() => setAction(action)}>
                  {t.policies.setTo(t.policies.ruleAction[action])}
                </Button>
              ))}
              <Button
                size="sm"
                variant="danger"
                onClick={() => {
                  onChange(rules.filter((entry) => !ids.includes(entry.key)));
                  clear();
                }}
              >
                <Trash2 />
                {t.policies.delete}
              </Button>
            </div>
          ) : null}
          <DataTable
            label={t.policies.draftOf(base.version)}
            columns={columns}
            rows={rows}
            selection={selection}
            rowName={(entry) => entry.rule.name}
            getRowId={(entry) => entry.key}
            onRowClick={(entry) => {
              const index = indexOf.get(entry.key) ?? -1;
              setSheet({ mode: { kind: "edit", rule: entry.rule, problems: problemsFor(index) }, index });
            }}
            empty={{ icon: needle ? Search : ListChecks, title: needle ? t.policies.noMatch : t.policies.noRules }}
          />
        </>
      ) : (
        <RulesJson text={json.text} onTextChange={editJson} parsed={json.parsed} rules={inputs} problems={problems} />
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
      <SaveVersionDialog
        open={saving}
        onOpenChange={setSaving}
        policy={policy}
        basedOnLatest={basedOnLatest}
        rules={inputs}
        diff={diff}
        eligible={canSave}
        onSaved={(saved) => guard.leave(() => onDone(saved))}
      />
      <ConfirmDialog
        open={discardingJson}
        onOpenChange={setDiscardingJson}
        title={t.common.discardTitle}
        description={t.policies.jsonDiscardBody}
        confirmLabel={t.common.discard}
        onConfirm={async () => setJson(null)}
      />
      {guard.dialog}
    </Panel>
  );
}

function checked({ byRule, overall }: { byRule: RuleProblem[]; overall: FieldError[] }): Verdict {
  return byRule.length + overall.length > 0 ? { kind: "problems", byRule, overall } : { kind: "valid" };
}

function VerdictText({ verdict }: { verdict: Verdict }) {
  const { t } = useI18n();
  switch (verdict.kind) {
    case "empty":
      return null;
    case "unparsed":
      return <span className="text-danger-text">{t.policies.jsonPending}</span>;
    case "unchecked":
      return <span className="text-fg-muted">{t.policies.checkedOnSave}</span>;
    case "checking":
      return <span className="text-fg-muted">{t.policies.checking}</span>;
    case "failed":
      return <span className="text-danger-text">{t.policies.checkFailed}</span>;
    case "problems":
      return <span className="text-danger-text">{t.policies.problemCount(verdict.byRule.length + verdict.overall.length)}</span>;
    case "valid":
      return <span className="text-accent-text">{t.policies.allValid}</span>;
  }
}

/** Every place that runs a version of this policy, on how many of its instances, and the way to run it in another. */
function WhereItRuns({ policy, version }: { policy: Policy; version: number | undefined }) {
  const { t } = useI18n();
  const { may } = useMe();
  const applications = useApplications();
  const coverage = useCoverage();
  // Where the dialog may assign: one place it runs already, or all it could.
  const [places, setPlaces] = useState<readonly PolicyScopeView[] | null>(null);
  const shownPlaces = useLastShown(places);
  const chosen = version ?? policy.latest_version;
  const owner = applications.filter((app) => !policy.application_id || app.id === policy.application_id);
  const scopes: PolicyScopeView[] = [
    ...(policy.application_id ? [] : [{ kind: "installation" as const }]),
    ...owner.flatMap((app): PolicyScopeView[] => {
      const application = { application_id: app.id, application_name: app.name };
      return [
        { kind: "application", ...application },
        ...app.environments.map((environment) => ({
          kind: "environment" as const,
          ...application,
          environment_id: environment.id,
          environment_name: environment.name,
        })),
      ];
    }),
  ];
  const assignable = may("createPolicyAssignment") && !policy.archived_at && chosen !== undefined;
  return (
    <Panel
      title={t.policies.whereItRuns}
      actions={
        assignable ? (
          <Button size="sm" onClick={() => setPlaces(scopes)}>
            {t.policies.assignTo}
          </Button>
        ) : null
      }
    >
      {policy.assignments.length === 0 ? (
        <p className="text-sm text-fg-muted">{t.policies.notAssigned}</p>
      ) : (
        <ul className="grid gap-3">
          {policy.assignments.map((assignment) => {
            const here = together(coverage.data?.items.filter((environment) => environment.assignment?.id === assignment.id) ?? []);
            return (
              <li key={assignment.id} className="grid gap-1 text-sm">
                <p className="flex flex-wrap items-center gap-x-3 gap-y-1">
                  <span className="font-medium">{scopeName(t, assignment.scope)}</span>
                  <span className="text-fg-muted">{rolloutText(t, assignment)}</span>
                  <span className="ml-auto" />
                  {assignable && assignment.target && assignment.target.version !== chosen ? (
                    <Button size="sm" onClick={() => setPlaces([assignment.scope])}>
                      {assignment.target.version < chosen ? t.policies.updateTo(chosen) : t.policies.goBackTo(chosen)}
                    </Button>
                  ) : null}
                  {assignment.scope.application_id ? (
                    <Link
                      to="/apps/$appId/protection"
                      params={{ appId: assignment.scope.application_id }}
                      search={{ env: assignment.scope.environment_id }}
                      className={cn("text-xs", linkClass)}
                    >
                      {t.policies.openProtection}
                    </Link>
                  ) : null}
                </p>
                {coverage.data ? (
                  <RunningPolicy
                    running={runningUnder(assignment, here.running)}
                    agents={here.agents}
                    label={t.policies.runsIn(scopeName(t, assignment.scope))}
                  />
                ) : null}
              </li>
            );
          })}
        </ul>
      )}
      <AssignDialog
        scopes={shownPlaces ?? scopes}
        start={chosen === undefined ? undefined : { policy_id: policy.id, policy_name: policy.name, version: chosen }}
        open={places !== null}
        onOpenChange={(open) => !open && setPlaces(null)}
      />
    </Panel>
  );
}
