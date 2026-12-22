import { zodResolver } from "@hookform/resolvers/zod";
import { MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { createEnvironmentMutation, deleteEnvironmentMutation, updateEnvironmentMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Application, Environment, EnvironmentKind } from "@/api/gen/types.gen";
import { useApplicationsFetchedAt, useMe } from "@/api/me";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { useDiscardGuard } from "@/ui/discard-guard";
import { applyFieldErrors, type ErrorPlaces, useEditForm } from "@/lib/form";
import { Badge } from "@/ui/badge";
import { Button, IconButton } from "@/ui/button";
import { type Column, DataTable, timeWidth } from "@/ui/data-table";
import { ConfirmDialog, SubjectDialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Menu, MenuContent, MenuItem, MenuTrigger } from "@/ui/menu";
import { Panel } from "@/ui/page";
import { Select } from "@/ui/select";
import { Notice } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { toast } from "@/ui/toaster";
import { FormError } from "@/ui/form-error";
import { environmentKinds, environmentSchema } from "../applications/schemas";
import { useLastShown } from "@/ui/overlay";
import { FormFooter } from "@/ui/form-footer";

/** Where this form shows each server field error; any other is said at the form level. */
const errorPlaces: ErrorPlaces = {
  "/name": "name",
  "/kind": "kind",
};

export function EnvironmentsPanel({ app }: { app: Application }) {
  const { t } = useI18n();
  const { may } = useMe();
  // The environment's id: the form reads it from the application as it is now, not as it was when opened.
  const [editing, setEditing] = useState<string | "new" | null>(null);
  const [deleting, setDeleting] = useState<Environment | null>(null);
  const deletingShown = useLastShown(deleting);
  const remove = useAction(
    {
      ...deleteEnvironmentMutation(),
      onSuccess: (_, { path }) => {
        const name = app.environments.find((environment) => environment.id === path.envID)?.name;
        toast.success(name ? t.appSettings.envDeleted(name) : t.appSettings.envDeletedUnnamed);
      },
    },
    "inline",
  );

  const columns: Column<Environment>[] = [
    { id: "name", header: t.applications.envName, primary: true, cell: (environment) => <span className="font-medium">{environment.name}</span> },
    {
      id: "kind",
      header: t.applications.envKind,
      width: 10,
      rank: 1,
      cell: (environment) => <Badge tone="outline">{t.environmentKind[environment.kind]}</Badge>,
    },
    {
      id: "created",
      header: t.applications.created,
      className: "text-fg-muted",
      width: timeWidth,
      rank: 2,
      cell: (environment) => <RelativeTime value={environment.created_at} />,
    },
    ...(may("updateEnvironment") || may("deleteEnvironment")
      ? [
          {
            id: "actions",
            header: <span className="sr-only">{t.common.edit}</span>,
            align: "right" as const,
            action: true as const,
            width: 3.5,
            cell: (environment: Environment) => (
              <Menu>
                <MenuTrigger asChild>
                  <IconButton label={t.common.actionsFor(environment.name)}>
                    <MoreHorizontal />
                  </IconButton>
                </MenuTrigger>
                <MenuContent>
                  {may("updateEnvironment") ? (
                    <MenuItem onSelect={() => setEditing(environment.id)}>
                      <Pencil />
                      {t.appSettings.editEnvironment}
                    </MenuItem>
                  ) : null}
                  {may("deleteEnvironment") ? (
                    <MenuItem tone="danger" disabled={app.environments.length === 1} onSelect={() => setDeleting(environment)}>
                      <Trash2 />
                      {t.appSettings.deleteEnvironment}
                    </MenuItem>
                  ) : null}
                </MenuContent>
              </Menu>
            ),
          },
        ]
      : []),
  ];

  return (
    <Panel
      title={t.applications.environments}
      description={t.appSettings.environmentsBody}
      flush
      actions={
        may("createEnvironment") ? (
          <Button size="sm" onClick={() => setEditing("new")}>
            <Plus />
            {t.applications.addEnvironment}
          </Button>
        ) : null
      }
    >
      <DataTable
        label={t.applications.environments}
        columns={columns}
        rows={app.environments}
        getRowId={(environment) => environment.id}
        className="rounded-none border-0"
      />
      <EnvironmentDialog app={app} environment={editing} onClose={() => setEditing(null)} />
      <ConfirmDialog
        open={deleting !== null}
        onOpenChange={(open) => !open && setDeleting(null)}
        title={t.appSettings.deleteEnvTitle(deletingShown?.name ?? "")}
        description={t.appSettings.deleteEnvBody}
        confirmLabel={t.appSettings.deleteEnvironment}
        errors={{ conflict: t.appSettings.deleteEnvBody }}
        onConfirm={() => remove.runAsync({ path: { appID: app.id, envID: deleting?.id ?? "" } })}
      />
    </Panel>
  );
}

function EnvironmentDialog({ app, environment, onClose }: { app: Application; environment: string | "new" | null; onClose: () => void }) {
  return (
    <SubjectDialog subject={environment} onOpenChange={(open) => !open && onClose()}>
      {(shown) => <EnvironmentForm app={app} environment={shown} close={onClose} />}
    </SubjectDialog>
  );
}

/**
 * Creates an environment, or edits one as the application holds it now. One deleted while open keeps its last values on
 * screen, says it no longer exists, and cannot be saved.
 */
function EnvironmentForm({ app, environment, close }: { app: Application; environment: string | "new"; close: () => void }) {
  const { t } = useI18n();
  const schema = useMemo(() => environmentSchema(t), [t]);
  const current = environment === "new" ? undefined : app.environments.find((candidate) => candidate.id === environment);
  const existing = useLastShown(current) ?? null;
  const gone = environment !== "new" && current === undefined;
  const server: { name: string; kind: EnvironmentKind } = existing ? { name: existing.name, kind: existing.kind } : { name: "", kind: "production" };
  const { form, changed, submit, saved } = useEditForm(server, zodResolver(schema), useApplicationsFetchedAt(), existing?.revision);
  const done = (message: string) => {
    toast.success(message);
    return guard.leave(close);
  };
  const create = useAction(
    {
      ...createEnvironmentMutation(),
      onSuccess: (environment) => done(t.appSettings.envCreated(environment.name)),
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );
  const update = useAction(
    {
      ...updateEnvironmentMutation(),
      onSuccess: (environment) => {
        saved(environment);
        return done(t.appSettings.envSaved(environment.name));
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );
  const action = existing ? update : create;
  const guard = useDiscardGuard(changed.size > 0, { busy: action.isPending });

  const onSubmit = submit((next, edits, revision) => {
    if (gone) return;
    if (!existing) return create.run({ path: { appID: app.id }, body: next });
    const body = { ...(edits.has("name") ? { name: next.name } : {}), ...(edits.has("kind") ? { kind: next.kind } : {}) };
    if (Object.keys(body).length === 0) return close();
    update.run({ path: { appID: app.id, envID: existing.id }, body: { ...body, expected_revision: revision } });
  });
  const { errors } = form.formState;

  return (
    <>
      <DialogContent
        title={existing ? t.appSettings.editEnvironment : t.applications.addEnvironment}
        busy={action.isPending}
        footer={
          <FormFooter
            form="environment"
            submit={existing ? t.common.saveChanges : t.applications.addEnvironment}
            onCancel={() => guard.confirm(close)}
            pending={action.isPending}
            disabled={gone}
          />
        }
      >
        <form id="environment" onSubmit={(event) => void onSubmit(event)} noValidate className="grid gap-4">
          {gone ? <Notice tone="warn">{t.errors.notFound}</Notice> : null}
          <Field label={t.applications.envName} hint={t.applications.envNameHint} error={errors.name?.message}>
            {(control) => <Input {...control} {...form.register("name")} maxLength={40} spellCheck={false} autoCapitalize="none" />}
          </Field>
          <Field label={t.applications.envKind} error={errors.kind?.message}>
            {(control) => (
              <Select
                {...control}
                value={form.watch("kind")}
                onValueChange={(kind) => form.setValue("kind", kind, { shouldDirty: true })}
                options={environmentKinds.map((kind) => ({ value: kind, label: t.environmentKind[kind] }))}
              />
            )}
          </Field>
          <FormError form={form} />
        </form>
      </DialogContent>
      {guard.dialog}
    </>
  );
}
