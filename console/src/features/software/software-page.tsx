import { getRouteApi } from "@tanstack/react-router";
import { useI18n } from "@/i18n";
import { Page, PageHeader } from "@/ui/page";
import { Segmented } from "@/ui/segmented";
import { BaselineView } from "./baseline-view";
import { DependenciesView, ExportDependencies } from "./dependencies-view";

const route = getRouteApi("/_app/apps/$appId/software");

export function SoftwarePage() {
  const { t } = useI18n();
  const { view = "dependencies" } = route.useSearch();
  const navigate = route.useNavigate();
  return (
    <Page>
      <PageHeader
        title={t.nav.software}
        description={t.software.description}
        actions={
          <>
            {view === "dependencies" ? <ExportDependencies /> : null}
            <Segmented
              label={t.nav.software}
              value={view}
              onValueChange={(next) => void navigate({ search: (previous) => ({ env: previous.env, view: next === "dependencies" ? undefined : next }) })}
              options={[
                { value: "dependencies", label: t.software.dependencies },
                { value: "baseline", label: t.software.baseline },
              ]}
            />
          </>
        }
      />
      {view === "baseline" ? <BaselineView /> : <DependenciesView />}
    </Page>
  );
}
