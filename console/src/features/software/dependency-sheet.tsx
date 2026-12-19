import { Link } from "@tanstack/react-router";
import { ExternalLink } from "lucide-react";
import type { Application, Dependency } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { Badge } from "@/ui/badge";
import { DescriptionList } from "@/ui/page";
import { Sheet } from "@/ui/sheet";
import { CopyButton } from "@/ui/text";
import { DateTime } from "@/ui/time";
import { SeverityBadge } from "../events/presentation";
import { KevBadge } from "./presentation";
import { useLastShown } from "@/ui/overlay";

export function DependencySheet({ app, dependency, onClose }: { app: Application; dependency: Dependency | undefined; onClose: () => void }) {
  const shown = useLastShown(dependency);
  return (
    <Sheet
      open={dependency !== undefined}
      onOpenChange={(open) => !open && onClose()}
      title={shown?.name ?? ""}
      description={shown ? `${shown.version} · ${shown.ecosystem}` : undefined}
    >
      {shown ? <DependencyDetail app={app} dependency={shown} /> : null}
    </Sheet>
  );
}

function DependencyDetail({ app, dependency }: { app: Application; dependency: Dependency }) {
  const { t, fmt } = useI18n();
  const environment = app.environments.find((candidate) => candidate.id === dependency.environment_id);
  return (
    <div className="grid gap-6">
      <DescriptionList
        items={[
          {
            label: t.software.path,
            value: dependency.package_path ? (
              <span className="flex items-start gap-1">
                <code className="min-w-0 font-mono text-[13px] break-all">{dependency.package_path}</code>
                <CopyButton value={dependency.package_path} name={t.software.path} className="-my-1 shrink-0" />
              </span>
            ) : (
              <span className="text-fg-subtle">{t.software.notReported}</span>
            ),
          },
          {
            label: t.software.licenses,
            value: dependency.licenses?.length ? (
              <span className="flex flex-wrap gap-1">
                {dependency.licenses.map((license) => (
                  <Badge key={license} tone="outline">
                    {license}
                  </Badge>
                ))}
              </span>
            ) : (
              <span className="text-fg-subtle">{t.software.notReported}</span>
            ),
          },
          { label: t.software.environment, value: environment?.name ?? <span className="text-fg-subtle">{t.software.unattributed}</span> },
          {
            label: t.software.reportedBy,
            value: dependency.agent_id ? (
              <Link
                to="/apps/$appId/instances"
                params={{ appId: app.id }}
                search={{ agent: dependency.agent_id }}
                className="font-mono text-[13px] hover:text-accent-text hover:underline"
              >
                {dependency.agent_id}
              </Link>
            ) : (
              <span className="text-fg-subtle">{t.software.notReported}</span>
            ),
          },
          { label: t.software.lastSeen, value: <DateTime value={dependency.observed_at} /> },
        ]}
      />
      <section className="grid gap-2">
        <h3 className="text-sm font-semibold">{t.software.vulnerabilities}</h3>
        {dependency.vulnerabilities.length === 0 ? (
          <p className="text-sm text-fg-subtle">{t.software.noneKnown}</p>
        ) : (
          <table className="w-full text-sm">
            <thead className="text-left text-xs text-fg-muted">
              <tr className="border-b">
                <th className="py-2 pr-3 font-medium">{t.software.vulnerabilityId}</th>
                <th className="py-2 pr-3 font-medium">{t.software.minSeverity}</th>
                <th className="py-2 pr-3 text-right font-medium">{t.software.cvss}</th>
                <th className="py-2 font-medium">{t.software.fixedIn}</th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {dependency.vulnerabilities.map((vulnerability) => (
                <tr key={vulnerability.id}>
                  <td className="py-2 pr-3">
                    <a
                      href={`https://osv.dev/vulnerability/${encodeURIComponent(vulnerability.id)}`}
                      target="_blank"
                      rel="noreferrer"
                      aria-label={t.software.openAdvisory(vulnerability.id)}
                      className="inline-flex items-center gap-1 font-mono text-[13px] hover:text-accent-text hover:underline"
                    >
                      {vulnerability.id}
                      <ExternalLink className="size-3 text-fg-subtle" />
                    </a>
                  </td>
                  <td className="py-2 pr-3">
                    <span className="flex items-center gap-1.5">
                      <SeverityBadge severity={vulnerability.severity} />
                      {vulnerability.known_exploited ? <KevBadge /> : null}
                    </span>
                  </td>
                  <td className="py-2 pr-3 text-right tnum">
                    {vulnerability.cvss !== undefined ? fmt.number(vulnerability.cvss, { minimumFractionDigits: 1, maximumFractionDigits: 1 }) : "—"}
                  </td>
                  <td className="py-2">
                    {vulnerability.fixed_version ? (
                      <code className="font-mono text-[13px]">{vulnerability.fixed_version}</code>
                    ) : (
                      <span className="text-fg-subtle">{t.software.noFix}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>
    </div>
  );
}
