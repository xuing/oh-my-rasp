import { KeyRound, RotateCw } from "lucide-react";
import { useState } from "react";
import { rotateApplicationSecretMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Application, ApplicationSecret } from "@/api/gen/types.gen";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { ConfirmDialog, Dialog, DialogContent } from "@/ui/dialog";
import { Panel } from "@/ui/page";
import { useAction } from "@/api/use-action";
import { SecretReveal } from "../applications/secret-reveal";
import { useLastShown } from "@/ui/overlay";

export function SecretPanel({ app, canManage }: { app: Application; canManage: boolean }) {
  const { t, fmt } = useI18n();
  const [confirming, setConfirming] = useState(false);
  const [rotated, setRotated] = useState<ApplicationSecret | null>(null);
  const shown = useLastShown(rotated);
  const rotate = useAction(
    {
      ...rotateApplicationSecretMutation(),
      onSuccess: (secret) => {
        setRotated(secret);
      },
    },
    "inline",
  );

  return (
    <Panel
      title={t.appSettings.secret}
      description={t.appSettings.secretBody}
      actions={
        canManage ? (
          <Button size="sm" onClick={() => setConfirming(true)}>
            <RotateCw />
            {t.appSettings.rotate}
          </Button>
        ) : null
      }
    >
      <p className="flex items-center gap-3 text-sm">
        <KeyRound className="size-4 text-fg-subtle" />
        <code className="font-mono">{t.appSettings.secretPreview(app.secret_preview)}</code>
        <span className="text-fg-subtle">{t.appSettings.secretVersion(fmt.number(app.secret_version))}</span>
      </p>
      <ConfirmDialog
        open={confirming}
        onOpenChange={setConfirming}
        title={t.appSettings.rotateTitle}
        description={t.appSettings.rotateBody}
        confirmLabel={t.appSettings.rotate}
        errors={{ conflict: t.appSettings.rotateStale }}
        onConfirm={() => rotate.mutateAsync({ path: { appID: app.id }, body: { expected_secret_version: app.secret_version } })}
      />
      <Dialog open={rotated !== null} onOpenChange={(open) => !open && setRotated(null)}>
        <DialogContent
          dismissible={false}
          className="max-w-2xl"
          title={t.appSettings.rotatedTitle}
          footer={
            <Button variant="primary" onClick={() => setRotated(null)}>
              {t.common.close}
            </Button>
          }
        >
          {shown ? <SecretReveal app={app} secret={shown.secret} /> : null}
        </DialogContent>
      </Dialog>
    </Panel>
  );
}
