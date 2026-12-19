import { useMutation, useQueryClient } from "@tanstack/react-query";
import { useNavigate } from "@tanstack/react-router";
import { Trash2 } from "lucide-react";
import { useState } from "react";
import { deleteApplicationMutation } from "@/api/gen/@tanstack/react-query.gen";
import { invalidateOperations } from "@/api/invalidate";
import { policyQueries } from "../policies/presentation";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { useAppScope } from "@/shell/app-scope";
import { Button } from "@/ui/button";
import { ConfirmDialog } from "@/ui/dialog";
import { Page, PageHeader, Panel } from "@/ui/page";
import { toast } from "@/ui/toaster";
import { EnvironmentsPanel } from "./environments-panel";
import { GeneralPanel } from "./general-panel";
import { SecretPanel } from "./secret-panel";

export function AppSettingsPage() {
  const { t } = useI18n();
  const { app } = useAppScope();
  const canManage = useMe().can("applications:manage");
  return (
    <Page className="max-w-4xl">
      <PageHeader title={t.nav.appSettings} description={t.appSettings.description} />
      <GeneralPanel app={app} canManage={canManage} />
      <EnvironmentsPanel app={app} canManage={canManage} />
      <SecretPanel app={app} canManage={canManage} />
      {canManage ? <DangerPanel /> : null}
    </Page>
  );
}

function DangerPanel() {
  const { t } = useI18n();
  const { app } = useAppScope();
  const navigate = useNavigate();
  const queryClient = useQueryClient();
  const [confirming, setConfirming] = useState(false);
  const remove = useMutation({
    ...deleteApplicationMutation(),
    onSuccess: async () => {
      toast.success(t.appSettings.deleted(app.name));
      await navigate({ to: "/applications" });
      void invalidateOperations(queryClient, ["listApplications", "getApplication", ...policyQueries]);
    },
  });
  return (
    <Panel title={t.appSettings.danger} description={t.appSettings.dangerBody} className="border-danger/40">
      <Button variant="danger" onClick={() => setConfirming(true)}>
        <Trash2 />
        {t.appSettings.danger}
      </Button>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={t.appSettings.deleteTitle(app.name)}
        description={t.appSettings.dangerBody}
        confirmLabel={t.appSettings.danger}
        confirmPhrase={app.name}
        onConfirm={() => remove.mutateAsync({ path: { appID: app.id } })}
      />
    </Panel>
  );
}
