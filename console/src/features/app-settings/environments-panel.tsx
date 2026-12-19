import { zodResolver } from "@hookform/resolvers/zod";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
import { useMemo, useState } from "react";
import { useForm } from "react-hook-form";
import { errorMessage } from "@/api/errors";
import { createEnvironmentMutation, deleteEnvironmentMutation, updateEnvironmentMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Application, Environment, EnvironmentKind } from "@/api/gen/types.gen";
import { invalidateOperations, type Operation } from "@/api/invalidate";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors } from "@/lib/form";
import { Badge } from "@/ui/badge";
import { Button } from "@/ui/button";
import { type Column, DataTable } from "@/ui/data-table";
import { ConfirmDialog, Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Menu, MenuContent, MenuItem, MenuTrigger } from "@/ui/menu";
import { Panel } from "@/ui/page";
import { Select } from "@/ui/select";
import { Notice } from "@/ui/states";
import { RelativeTime } from "@/ui/time";
import { toast } from "@/ui/toaster";
import { environmentKinds, environmentSchema } from "../applications/schemas";

const applicationQueries = ["listApplications", "getApplication"] as const satisfies readonly Operation[];

export function EnvironmentsPanel({ app, canManage }: { app: Application; canManage: boolean }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const [editing, setEditing] = useState<Environment | "new" | null>(null);
  const [deleting, setDeleting] = useState<Environment | null>(null);
  const remove = useMutation({
    ...deleteEnvironmentMutation(),
    onSuccess: () => {
      toast.success(t.appSettings.envDeleted);
      void invalidateOperations(queryClient, applicationQueries);
    },
  });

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
                  <Button variant="ghost" size="icon-sm" aria-label={t.common.edit}>
                    <MoreHorizontal />
                  </Button>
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
        title={t.appSettings.deleteEnvTitle(deleting?.name ?? "")}
        description={t.appSettings.deleteEnvBody}
        confirmLabel={t.appSettings.deleteEnvironment}
        errors={{ conflict: t.appSettings.deleteEnvBody }}
        onConfirm={() => remove.mutateAsync({ path: { appID: app.id, envID: deleting?.id ?? "" } })}
      />
    </Panel>
  );
}

function EnvironmentDialog({ app, environment, onClose }: { app: Application; environment: Environment | "new" | null; onClose: () => void }) {
  const { t } = useI18n();
  const queryClient = useQueryClient();
  const schema = useMemo(() => environmentSchema(t), [t]);
  const existing = environment === "new" ? null : environment;
  const values: { name: string; kind: EnvironmentKind } = existing ? { name: existing.name, kind: existing.kind } : { name: "", kind: "production" };
  const form = useForm({ resolver: zodResolver(schema), values });
  const done = (message: string) => {
    toast.success(message);
    void invalidateOperations(queryClient, applicationQueries);
    onClose();
  };
  const create = useAction({
    ...createEnvironmentMutation(),
    onSuccess: () => done(t.appSettings.envCreated),
    onError: (error) => applyFieldErrors(form, error, t),
  });
  const update = useAction({
    ...updateEnvironmentMutation(),
    onSuccess: () => done(t.appSettings.envSaved),
    onError: (error) => applyFieldErrors(form, error, t),
  });
  const action = existing ? update : create;

  const submit = form.handleSubmit((next) => {
    if (!existing) return create.run({ path: { appID: app.id }, body: next });
    const body = { ...(next.name !== existing.name ? { name: next.name } : {}), ...(next.kind !== existing.kind ? { kind: next.kind } : {}) };
    if (Object.keys(body).length === 0) return onClose();
    update.run({ path: { appID: app.id, envID: existing.id }, body });
  });
  const close = (open: boolean) => {
    if (open) return;
    create.reset();
    update.reset();
    onClose();
  };
  const { errors } = form.formState;

  return (
    <Dialog open={environment !== null} onOpenChange={close}>
      <DialogContent
        title={existing ? t.appSettings.editEnvironment : t.applications.addEnvironment}
        footer={
          <>
            <Button onClick={() => close(false)}>{t.common.cancel}</Button>
            <Button type="submit" form="environment" variant="primary" pending={action.isPending}>
              {existing ? t.common.save : t.common.create}
            </Button>
          </>
        }
      >
        <form id="environment" onSubmit={submit} noValidate className="grid gap-4">
          <Field label={t.applications.envName} hint={t.applications.envNameHint} error={errors.name?.message}>
            {(control) => <Input {...control} {...form.register("name")} maxLength={40} spellCheck={false} autoCapitalize="none" />}
          </Field>
          <Field label={t.applications.envKind}>
            {(control) => (
              <Select
                {...control}
                value={form.watch("kind")}
                onValueChange={(kind) => form.setValue("kind", kind, { shouldDirty: true })}
                options={environmentKinds.map((kind) => ({ value: kind, label: t.environmentKind[kind] }))}
              />
            )}
          </Field>
          {action.isError && Object.keys(errors).length === 0 ? <Notice tone="danger">{errorMessage(action.error, t)}</Notice> : null}
        </form>
      </DialogContent>
    </Dialog>
  );
}
