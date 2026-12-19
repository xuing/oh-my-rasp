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
  const { view = "rules" } = route.useSearch();
  const navigate = route.useNavigate();
  return (
    <Page>
      <PageHeader
        title={t.nav.alerts}
        description={t.alerts.description}
        actions={
          <>
            <Segmented
              label={t.nav.alerts}
              value={view}
              onValueChange={(next) => void navigate({ search: { view: next === "rules" ? undefined : next } })}
              options={[
                { value: "rules", label: t.alerts.rules },
                { value: "deliveries", label: t.alerts.deliveries },
              ]}
            />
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
