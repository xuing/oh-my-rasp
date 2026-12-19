import { useQuery } from "@tanstack/react-query";
import { getSystemSettingsOptions, getSystemVersionOptions } from "@/api/gen/@tanstack/react-query.gen";
import { useI18n } from "@/i18n";
import { DescriptionList, Page, PageHeader, Panel } from "@/ui/page";
import { ErrorState, Skeleton } from "@/ui/states";
import { Identifier } from "@/ui/text";
import { DateTime } from "@/ui/time";
import { CleanupPanel } from "./cleanup-panel";
import { SettingsPanel } from "./settings-panel";

export function SystemPage() {
  const { t } = useI18n();
  const settings = useQuery(getSystemSettingsOptions());
  const version = useQuery(getSystemVersionOptions());
  return (
    <Page>
      <PageHeader title={t.nav.system} description={t.system.description} />
      <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,3fr)_minmax(0,2fr)]">
        {settings.isError ? (
          <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />
        ) : settings.data ? (
          <SettingsPanel key={settings.data.updated_at ?? "unset"} settings={settings.data} />
        ) : (
          <Skeleton className="h-64" />
        )}
        <Panel title={t.system.version}>
          {version.isError ? (
            <ErrorState error={version.error} onRetry={() => void version.refetch()} />
          ) : version.data ? (
            <DescriptionList
              items={[
                { label: t.system.component, value: version.data.component },
                { label: t.system.version, value: <span className="font-mono text-[13px]">{version.data.version}</span> },
                { label: t.system.commit, value: <Identifier value={version.data.commit} /> },
                { label: t.system.buildTime, value: <DateTime value={version.data.build_time} /> },
                { label: t.system.goVersion, value: <span className="font-mono text-[13px]">{version.data.go_version}</span> },
              ]}
            />
          ) : (
            <Skeleton className="h-32" />
          )}
        </Panel>
      </div>
      <CleanupPanel />
    </Page>
  );
}
