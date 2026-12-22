import { KeyRound, RotateCw } from "lucide-react";
import { useState } from "react";
import { rotateApplicationSecretMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Application, ApplicationSecret } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { ConfirmDialog, DialogContent, SubjectDialog } from "@/ui/dialog";
import { Panel } from "@/ui/page";
import { Notice } from "@/ui/states";
import { CodeBlock } from "@/ui/text";
import { useAction } from "@/api/use-action";
import { useDiscardGuard } from "@/ui/discard-guard";
import { SecretReveal } from "../applications/secret-reveal";

export function SecretPanel({ app }: { app: Application }) {
  const { t, fmt } = useI18n();
  const { may } = useMe();
  // The version on screen when the operator chose Rotate: the confirmation replaces that one, never a secret the operator
  // never saw. A rotation elsewhere seen while it is open holds it; one not yet seen fails with a conflict.
  const [confirming, setConfirming] = useState<number | null>(null);
  const moved = confirming !== null && confirming !== app.secret_version;
  const [rotated, setRotated] = useState<ApplicationSecret | null>(null);
  const rotate = useAction(
    {
      ...rotateApplicationSecretMutation(),
      onSuccess: (secret) => {
        setRotated(secret);
      },
    },
    "inline",
  );

  // From the confirmed rotation until the operator closes the new secret, leaving would lose it: the old one no
  // longer works and the new one is shown only here, once.
  const guard = useDiscardGuard(rotate.isPending || rotated !== null, {
    title: t.applications.secretLeaveTitle,
    description: t.applications.secretLeaveBody,
    confirmLabel: t.applications.secretLeave,
  });

  // Once seen, the secret is kept nowhere: not in this state, not in the write's result.
  const acknowledge = () => {
    setRotated(null);
    rotate.reset();
  };

  return (
    <Panel
      title={t.appSettings.secret}
      description={t.appSettings.secretBody}
      actions={
        may("rotateApplicationSecret") ? (
          <Button size="sm" onClick={() => setConfirming(app.secret_version)}>
            <RotateCw />
            {t.appSettings.rotate}
          </Button>
        ) : null
      }
    >
      <p className="flex items-center gap-3 text-sm">
        <KeyRound className="size-4 text-fg-subtle" />
        {app.secret_preview === undefined ? (
          <span className="text-fg-muted">{t.appSettings.secretUnshown}</span>
        ) : (
          <code className="font-mono">{t.appSettings.secretPreview(app.secret_preview)}</code>
        )}
        <span className="text-fg-subtle">{t.appSettings.secretVersion(fmt.number(app.secret_version))}</span>
      </p>
      <ConfirmDialog
        open={confirming !== null}
        onOpenChange={(open) => !open && setConfirming(null)}
        title={t.appSettings.rotateTitle}
        description={t.appSettings.rotateBody}
        confirmLabel={t.appSettings.rotate}
        errors={{ conflict: t.appSettings.rotateStale }}
        disabled={moved}
        onConfirm={() => rotate.runAsync({ path: { appID: app.id }, body: { expected_secret_version: confirming ?? app.secret_version } })}
      >
        {moved ? <Notice tone="warn">{t.appSettings.rotatedMeanwhile(fmt.number(app.secret_version))}</Notice> : null}
      </ConfirmDialog>
      <SubjectDialog subject={rotated} onOpenChange={(open) => !open && acknowledge()}>
        {(shown) => (
          <DialogContent
            dismissible={false}
            title={t.appSettings.rotatedTitle}
            footer={
              <Button variant="primary" onClick={acknowledge}>
                {t.common.close}
              </Button>
            }
          >
            <SecretReveal secret={shown.secret} next={t.appSettings.rotatedNext}>
              <p className="text-sm text-fg-muted">{t.appSettings.rotatedNextBody}</p>
              <CodeBlock value={`OHMYRASP_APP_SECRET=${shown.secret}`} name={t.appSettings.rotatedVariable} />
            </SecretReveal>
          </DialogContent>
        )}
      </SubjectDialog>
      {guard.dialog}
    </Panel>
  );
}
