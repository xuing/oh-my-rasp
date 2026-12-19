import { zodResolver } from "@hookform/resolvers/zod";
import { MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { createEnvironmentMutation, deleteEnvironmentMutation, updateEnvironmentMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Application, Environment, EnvironmentKind } from "@/api/gen/types.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { useDiscardGuard } from "@/ui/discard-guard";
import { applyFieldErrors, type ErrorPlaces, useEditForm } from "@/lib/form";
import { Badge } from "@/ui/badge";
import { Button, IconButton } from "@/ui/button";
import { type Column, DataTable } from "@/ui/data-table";
import { ConfirmDialog, SubjectDialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Menu, MenuContent, MenuItem, MenuTrigger } from "@/ui/menu";
import { Panel } from "@/ui/page";
import { Select } from "@/ui/select";
import { RelativeTime } from "@/ui/time";
import { toast } from "@/ui/toaster";
import { FormError } from "@/ui/form-error";
import { environmentKinds, environmentSchema } from "../applications/schemas";
import { useLastShown } from "@/ui/overlay";

/** Where this form shows each server field error; any other is said at the form level. */
const errorPlaces: ErrorPlaces = {
  "/name": "name",
  "/kind": "kind",
};

export function EnvironmentsPanel({ app, canManage }: { app: Application; canManage: boolean }) {
  const { t } = useI18n();
  const [editing, setEditing] = useState<Environment | "new" | null>(null);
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
    { id: "name", header: t.applications.envName, cell: (environment) => <span className="font-medium">{environment.name}</span> },
    {
      id: "kind",
      header: t.applications.envKind,
      className: "w-40",
      cell: (environment) => <Badge tone="outline">{t.environmentKind[environment.kind]}</Badge>,
    },
    {
      id: "created",
      header: t.applications.created,
      className: "w-36 text-fg-muted",
      hideBelow: "sm",
      cell: (environment) => <RelativeTime value={environment.created_at} />,
    },
    ...(canManage
      ? [
          {
            id: "actions",
            header: <span className="sr-only">{t.common.edit}</span>,
            className: "w-12",
            align: "right" as const,
            cell: (environment: Environment) => (
              <Menu>
                <MenuTrigger asChild>
                  <IconButton label={t.common.actionsFor(environment.name)}>
                    <MoreHorizontal />
                  </IconButton>
                </MenuTrigger>
                <MenuContent>
                  <MenuItem onSelect={() => setEditing(environment)}>
                    <Pencil />
                    {t.appSettings.editEnvironment}
                  </MenuItem>
                  <MenuItem tone="danger" disabled={app.environments.length === 1} onSelect={() => setDeleting(environment)}>
                    <Trash2 />
                    {t.appSettings.deleteEnvironment}
                  </MenuItem>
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
        canManage ? (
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

function EnvironmentDialog({ app, environment, onClose }: { app: Application; environment: Environment | "new" | null; onClose: () => void }) {
  return (
    <SubjectDialog subject={environment} onOpenChange={(open) => !open && onClose()}>
      {(shown) => <EnvironmentForm app={app} environment={shown} close={onClose} />}
    </SubjectDialog>
  );
}

function EnvironmentForm({ app, environment, close }: { app: Application; environment: Environment | "new"; close: () => void }) {
  const { t } = useI18n();
  const schema = useMemo(() => environmentSchema(t), [t]);
  const existing = environment === "new" ? null : environment;
  const server: { name: string; kind: EnvironmentKind } = existing ? { name: existing.name, kind: existing.kind } : { name: "", kind: "production" };
  const { form, changed, submit, saved } = useEditForm(server, zodResolver(schema));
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
        saved();
        return done(t.appSettings.envSaved(environment.name));
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );
  const action = existing ? update : create;
  const guard = useDiscardGuard(changed.size > 0, { busy: action.isPending });

  const onSubmit = submit((next, edits) => {
    if (!existing) return create.run({ path: { appID: app.id }, body: next });
    const body = { ...(edits.has("name") ? { name: next.name } : {}), ...(edits.has("kind") ? { kind: next.kind } : {}) };
    if (Object.keys(body).length === 0) return close();
    update.run({ path: { appID: app.id, envID: existing.id }, body });
  });
  const { errors } = form.formState;

  return (
    <>
      <DialogContent
        title={existing ? t.appSettings.editEnvironment : t.applications.addEnvironment}
        busy={action.isPending}
        footer={
          <>
            <Button onClick={() => guard.confirm(close)} disabled={action.isPending}>
              {t.common.cancel}
            </Button>
            <Button type="submit" form="environment" variant="primary" pending={action.isPending}>
              {existing ? t.common.save : t.common.create}
            </Button>
          </>
        }
      >
        <form id="environment" onSubmit={(event) => void onSubmit(event)} noValidate className="grid gap-4">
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
