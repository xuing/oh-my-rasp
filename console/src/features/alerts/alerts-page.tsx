import { getRouteApi } from "@tanstack/react-router";
import { Plus } from "lucide-react";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { Page, PageHeader } from "@/ui/page";
import { Segmented } from "@/ui/segmented";
import { DeliveriesView } from "./deliveries-view";
import { RulesView } from "./rules-view";

const route = getRouteApi("/_app/alerts/");

export function AlertsPage() {
  const { t } = useI18n();
  const { can } = useMe();
  // The deliveries view lists what the API shows only with alert_deliveries:read; without it the URL cannot select it.
  const deliveries = can("alert_deliveries:read");
  const search = route.useSearch();
  const view = deliveries ? (search.view ?? "rules") : "rules";
  const navigate = route.useNavigate();
  return (
    <Page>
      <PageHeader
        title={t.nav.alerts}
        description={t.alerts.description}
        actions={
          <>
            {deliveries ? (
              <Segmented
                label={t.nav.alerts}
                value={view}
                onValueChange={(next) => void navigate({ search: { view: next === "rules" ? undefined : next } })}
                options={[
                  { value: "rules", label: t.alerts.rules },
                  { value: "deliveries", label: t.alerts.deliveries },
                ]}
              />
            ) : null}
            {can("alert_rules:manage") ? (
              <Button variant="primary" onClick={() => void navigate({ search: { create: true } })}>
                <Plus />
                {t.alerts.newRule}
              </Button>
            ) : null}
          </>
        }
      />
      {view === "deliveries" ? <DeliveriesView /> : <RulesView />}
    </Page>
  );
}
