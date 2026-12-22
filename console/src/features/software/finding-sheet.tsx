import { Link } from "@tanstack/react-router";
import type { Application, BaselineFinding } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { DescriptionList } from "@/ui/page";
import { Sheet, SheetSection, SheetBody } from "@/ui/sheet";
import { CodeBlock, linkClass } from "@/ui/text";
import { DateTime } from "@/ui/time";
import { SeverityBadge } from "../events/presentation";
import { FindingStatus } from "./presentation";
import { useLastShown } from "@/ui/overlay";

export function FindingSheet({ app, finding, onClose }: { app: Application; finding: BaselineFinding | undefined; onClose: () => void }) {
  const shown = useLastShown(finding);
  return (
    <Sheet open={finding !== undefined} onOpenChange={(open) => !open && onClose()} title={shown?.title ?? ""} description={shown?.check_id}>
      {shown ? <FindingDetail app={app} finding={shown} /> : null}
    </Sheet>
  );
}

function FindingDetail({ app, finding }: { app: Application; finding: BaselineFinding }) {
  const { t } = useI18n();
  const environment = app.environments.find((candidate) => candidate.id === finding.environment_id);
  const attributes = finding.attributes && Object.keys(finding.attributes).length > 0 ? JSON.stringify(finding.attributes, null, 2) : undefined;
  return (
    <SheetBody>
      <DescriptionList
        items={[
          { label: t.software.status, value: <FindingStatus status={finding.status} /> },
          { label: t.software.minSeverity, value: <SeverityBadge severity={finding.severity} /> },
          { label: t.software.category, value: finding.category || "—" },
          { label: t.software.resource, value: finding.resource ? <code className="font-mono text-[13px] break-all">{finding.resource}</code> : "—" },
          {
            label: t.software.instance,
            value: (
              <Link to="/apps/$appId/instances" params={{ appId: app.id }} search={{ agent: finding.agent_id }} className={linkClass}>
                {finding.agent?.display_name ?? finding.agent_id}
              </Link>
            ),
          },
          { label: t.software.environment, value: environment?.name ?? finding.environment_id },
          { label: t.software.observed, value: <DateTime value={finding.observed_at} /> },
        ]}
      />
      {finding.remediation ? (
        <SheetSection title={t.software.remediation}>
          <p className="text-sm whitespace-pre-line text-fg-muted">{finding.remediation}</p>
        </SheetSection>
      ) : null}
      {attributes ? (
        <SheetSection title={t.software.attributes}>
          <CodeBlock value={attributes} name={t.software.attributes} />
        </SheetSection>
      ) : null}
    </SheetBody>
  );
}
