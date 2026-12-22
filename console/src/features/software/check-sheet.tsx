import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Link } from "@tanstack/react-router";
import { useState } from "react";
import { listBaselineFindingsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { Application, BaselineCheck, BaselineFinding, ListBaselineChecksData } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { useLastShown } from "@/ui/overlay";
import { DescriptionList } from "@/ui/page";
import { Pager } from "@/ui/pager";
import { Sheet, SheetBody, SheetSection } from "@/ui/sheet";
import { Spinner } from "@/ui/spinner";
import { ErrorState } from "@/ui/states";
import { CodeBlock, HostName, linkClass } from "@/ui/text";
import { RelativeTime } from "@/ui/time";
import { SeverityBadge } from "../events/presentation";
import { CheckCounts, FindingStatus } from "./presentation";

type Filters = NonNullable<ListBaselineChecksData["query"]>;
const limit = 50;

/** One check: how to fix it once, then every host it was run on, under the filters the list is under. */
export function CheckSheet({ app, check, filters, onClose }: { app: Application; check: BaselineCheck | undefined; filters: Filters; onClose: () => void }) {
  const shown = useLastShown(check);
  return (
    <Sheet open={check !== undefined} onOpenChange={(open) => !open && onClose()} title={shown?.title ?? ""} description={shown?.check_id}>
      {shown ? <CheckDetail key={shown.check_id} app={app} check={shown} filters={filters} /> : null}
    </Sheet>
  );
}

function CheckDetail({ app, check, filters }: { app: Application; check: BaselineCheck; filters: Filters }) {
  const { t } = useI18n();
  const [offset, setOffset] = useState(0);
  const findings = useQuery({
    ...listBaselineFindingsOptions({ query: { ...filters, check_id: check.check_id, limit, offset } }),
    placeholderData: keepPreviousData,
  });
  return (
    <SheetBody>
      <DescriptionList
        items={[
          { label: t.software.minSeverity, value: <SeverityBadge severity={check.severity} /> },
          { label: t.software.results, value: <CheckCounts check={check} /> },
          ...(check.category ? [{ label: t.software.category, value: check.category }] : []),
        ]}
      />
      {check.remediation ? (
        <SheetSection title={t.software.remediation}>
          <p className="text-sm whitespace-pre-line text-fg-muted">{check.remediation}</p>
        </SheetSection>
      ) : null}
      <SheetSection title={t.software.checkedOn}>
        {findings.isError ? (
          <ErrorState error={findings.error} onRetry={() => void findings.refetch()} />
        ) : findings.isPending ? (
          <Spinner />
        ) : (
          <ul aria-label={t.software.checkedOn} className="divide-y divide-border border-y border-border">
            {findings.data.items.map((finding) => (
              <Finding key={finding.id} app={app} finding={finding} />
            ))}
          </ul>
        )}
        <Pager offset={offset} limit={limit} total={findings.data?.total} onOffsetChange={setOffset} />
      </SheetSection>
    </SheetBody>
  );
}

function Finding({ app, finding }: { app: Application; finding: BaselineFinding }) {
  const { t } = useI18n();
  const environment = app.environments.find((candidate) => candidate.id === finding.environment_id);
  const attributes = finding.attributes && Object.keys(finding.attributes).length > 0 ? JSON.stringify(finding.attributes, null, 2) : undefined;
  return (
    <li className="grid gap-1 py-2.5 text-sm">
      <span className="flex items-center gap-2">
        <Link to="/apps/$appId/instances" params={{ appId: app.id }} search={{ agent: finding.agent_id }} className={`min-w-0 ${linkClass}`}>
          <HostName>{finding.agent?.display_name ?? finding.agent_id}</HostName>
        </Link>
        <span className="shrink-0 text-xs text-fg-subtle">{environment?.name ?? finding.environment_id}</span>
        <span className="ml-auto shrink-0">
          <FindingStatus status={finding.status} />
        </span>
      </span>
      <span className="flex items-baseline gap-3 text-xs text-fg-subtle">
        {finding.resource ? <code className="min-w-0 font-mono text-[13px] break-all text-fg-muted">{finding.resource}</code> : null}
        <RelativeTime value={finding.observed_at} className="ml-auto shrink-0" />
      </span>
      {attributes ? (
        <details>
          <summary className="w-fit cursor-pointer text-xs text-fg-muted hover:text-fg">{t.software.attributes}</summary>
          <CodeBlock value={attributes} name={t.software.attributes} className="mt-1.5" />
        </details>
      ) : null}
    </li>
  );
}
