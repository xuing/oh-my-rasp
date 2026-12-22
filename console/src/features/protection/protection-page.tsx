import { useQuery } from "@tanstack/react-query";
import { getApplicationSettingsOptions, getEnvironmentSettingsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { PolicyScopeView } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { useAppScope } from "@/shell/app-scope";
import { Page, PageHeader } from "@/ui/page";
import { ErrorState, Skeleton } from "@/ui/states";
import { scopeName } from "../policies/presentation";
import { PolicyPanel } from "./policy-panel";
import { SettingsForm } from "./settings-form";

/**
 * Everything an application or one of its environments runs: the policy, and the settings that apply whatever the
 * rules say. With an environment chosen, the page edits that environment's overrides; without one, the application.
 */
export function ProtectionPage() {
  const { t } = useI18n();
  const { may } = useMe();
  const { app, environment } = useAppScope();
  const scope: PolicyScopeView = environment
    ? { kind: "environment", application_id: app.id, application_name: app.name, environment_id: environment.id, environment_name: environment.name }
    : { kind: "application", application_id: app.id, application_name: app.name };
  const appSettings = useQuery({ ...getApplicationSettingsOptions({ path: { appID: app.id } }), enabled: !environment });
  const envSettings = useQuery({ ...getEnvironmentSettingsOptions({ path: { appID: app.id, envID: environment?.id ?? "" } }), enabled: Boolean(environment) });
  const settings = environment ? envSettings : appSettings;

  return (
    <Page>
      <PageHeader title={t.nav.protection} description={t.protection.description(scopeName(t, scope))} />
      <div className="grid gap-4">
        {may("listPolicyAssignments") ? <PolicyPanel key={`policy:${app.id}:${environment?.id ?? ""}`} scope={scope} /> : null}
        {settings.isPending ? (
          <Skeleton className="h-96" />
        ) : settings.isLoadingError ? (
          <ErrorState error={settings.error} onRetry={() => void settings.refetch()} />
        ) : (
          <SettingsForm
            key={`settings:${app.id}:${environment?.id ?? ""}`}
            settings={settings.data}
            fetchedAt={settings.dataUpdatedAt}
            level={environment ? "environment" : "application"}
            sourceNames={{ application: app.name, environment: environment?.name ?? "" }}
            readOnly={!may(environment ? "updateEnvironmentSettings" : "updateApplicationSettings")}
          />
        )}
      </div>
    </Page>
  );
}
