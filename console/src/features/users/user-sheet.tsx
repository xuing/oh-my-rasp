import { zodResolver } from "@hookform/resolvers/zod";
import { useQuery } from "@tanstack/react-query";
import { KeyRound, SearchX, Trash2, UserCheck, UserX } from "lucide-react";
import { useId, useMemo, useState } from "react";
import { type Control, Controller, useWatch } from "react-hook-form";
import { z } from "zod";
import { errorMessage, isApiError } from "@/api/errors";
import { createUserMutation, deleteUserMutation, getUserOptions, updateUserMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { Role, User, UserPatch } from "@/api/gen/types.gen";
import { zRole } from "@/api/gen/zod.gen";
import { useApplications, useMe } from "@/api/me";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
import { applyFieldErrors, type ErrorPlaces, useEditForm } from "@/lib/form";
import { passwordHint, passwordSchema } from "@/lib/password";
import { nameSchema } from "@/lib/text-schemas";
import { Button } from "@/ui/button";
import { Checkbox } from "@/ui/controls";
import { ConfirmDialog } from "@/ui/dialog";
import { useDiscardGuard } from "@/ui/discard-guard";
import { Field, FieldProblem } from "@/ui/field";
import { Input } from "@/ui/input";
import { Segmented } from "@/ui/segmented";
import { Sheet } from "@/ui/sheet";
import { EmptyState, ErrorState, Notice, Skeleton } from "@/ui/states";
import { toast } from "@/ui/toaster";
import { FormError } from "@/ui/form-error";
import { ResetPasswordDialog } from "./reset-password-dialog";
import { primaryRole, roles } from "./roles";
import { useLastShown } from "@/ui/overlay";
import { PasswordInput } from "@/ui/password-input";

/** Where this form shows each server field error; any other is said at the form level. */
/**
 * Where the user form shows each server field error, among the controls it renders: email and password only while
 * creating, access only for a role it limits, the application list only when access is limited to some.
 */
const errorPlaces = (creating: boolean, values: { role: string; mode: string }): ErrorPlaces => ({
  "/name": "name",
  ...(creating ? { "/email": "email", "/password": "password" } : {}),
  "/roles": "role",
  "/roles/#": "role",
  ...(values.role === "admin"
    ? {}
    : {
        "/access": "mode",
        "/access/mode": "mode",
        ...(values.mode === "selected" ? { "/access/application_ids": "application_ids", "/access/application_ids/#": "application_ids" } : {}),
      }),
});

const lastAdmin = (t: Catalog) => ({ conflict: t.users.lastAdmin });

function schemaFor(t: Catalog, creating: boolean) {
  return z.object({
    name: nameSchema(t, 120),
    email: creating ? z.email(t.errors.field.invalid_format).max(254, t.validation.atMost(254)) : z.string(),
    password: creating ? passwordSchema(t) : z.string(),
    role: zRole,
    mode: z.enum(["all", "selected"]),
    application_ids: z.array(z.string()),
  });
}

type FormValues = z.infer<ReturnType<typeof schemaFor>>;

/** What the sheet is open on: a new user, or one user by id. */
export type UserSheetSubject = { kind: "new" } | { kind: "user"; id: string };

/**
 * Add a user, or read and change one. A user is read by id, not taken from the list behind the sheet, so a sheet stays
 * open with its draft when its user leaves the list's filter (disabled elsewhere while the list shows active users), and
 * one deleted elsewhere reads as not found. The caller's own row edits only the name: the server refuses the rest.
 */
export function UserSheet({ subject, onClose }: { subject: UserSheetSubject | null; onClose: () => Promise<void> }) {
  const { t } = useI18n();
  const shown = useLastShown(subject);
  const id = shown?.kind === "user" ? shown.id : undefined;
  const query = useQuery({ ...getUserOptions({ path: { userID: id ?? "" } }), enabled: subject?.kind === "user" });
  const user = id === undefined ? undefined : query.data;
  const gone = id !== undefined && isApiError(query.error, "not_found");
  return (
    <Sheet
      open={subject !== null}
      onOpenChange={(next) => !next && onClose()}
      title={shown?.kind === "new" ? t.users.addUser : (user?.name ?? t.users.user)}
      description={user?.email}
    >
      {shown?.kind === "new" ? (
        <UserForm key="new" user={undefined} fetchedAt={0} onClose={onClose} />
      ) : gone ? (
        <EmptyState icon={SearchX} title={t.errors.notFound} className="m-5" />
      ) : query.isLoadingError ? (
        <ErrorState error={query.error} onRetry={() => void query.refetch()} className="m-5" />
      ) : user ? (
        <UserForm key={user.id} user={user} fetchedAt={query.dataUpdatedAt} onClose={onClose} />
      ) : (
        <div className="grid gap-3 p-5">
          <Skeleton className="h-5 w-40" />
          <Skeleton className="h-40" />
        </div>
      )}
    </Sheet>
  );
}

function UserForm({ user, fetchedAt, onClose }: { user: User | undefined; fetchedAt: number; onClose: () => Promise<void> }) {
  const { t } = useI18n();
  const { user: me, may } = useMe();
  const applications = useApplications();
  const editable = may(user ? "updateUser" : "createUser");
  const self = user?.id === me.id;
  const schema = useMemo(() => schemaFor(t, !user), [t, user]);
  const server: FormValues = {
    name: user?.name ?? "",
    email: user?.email ?? "",
    password: "",
    role: user ? primaryRole(user) : "viewer",
    mode: user?.access.mode ?? "selected",
    application_ids: applications.filter((app) => user?.access.application_ids.includes(app.id)).map((app) => app.id),
  };
  const { form, changed, incoming, submit, saved } = useEditForm(server, zodResolver(schema), fetchedAt, user?.revision);
  const { errors } = form.formState;
  const role = useWatch({ control: form.control, name: "role" });
  const [dialog, setDialog] = useState<"reset" | "disable" | "delete" | null>(null);

  // In the write's own onSuccess, so the sheet is gone before the refetch, and past the guard: the write is what the
  // operator asked for, even when it leaves edits unsaved (disabling or deleting a user mid-edit).
  const finish = (message: string) => {
    toast.success(message);
    return guard.leave(onClose);
  };
  const create = useAction(
    {
      ...createUserMutation(),
      onSuccess: (saved) => finish(t.users.created(saved.name)),
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces(!user, form.getValues()), lastAdmin(t)),
    },
    "inline",
  );
  const update = useAction(
    {
      ...updateUserMutation(),
      onSuccess: (user) => {
        saved(user);
        return finish(t.users.saved(user.name));
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces(!user, form.getValues()), lastAdmin(t)),
    },
    "inline",
  );
  const status = useAction(
    {
      ...updateUserMutation(),
      onSuccess: (saved) => finish(saved.disabled_at ? t.users.disabledToast(saved.name) : t.users.enabledToast(saved.name)),
    },
    "inline",
  );
  const remove = useAction({ ...deleteUserMutation(), onSuccess: () => user && finish(t.users.deletedToast(user.name)) }, "inline");
  const saving = create.isPending || update.isPending;
  // One write at a time, with nothing editable meanwhile: a save's answer closes the sheet, which would take an edit made
  // while it was out with it, and a second write would race the first.
  const busy = saving || status.isPending || remove.isPending;
  const guard = useDiscardGuard(changed.size > 0, { busy: saving });

  const onSubmit = submit((values, edits, revision) => {
    const access =
      values.role === "admin"
        ? { mode: "all" as const, application_ids: [] }
        : { mode: values.mode, application_ids: values.mode === "all" ? [] : values.application_ids };
    if (!user) {
      create.run({ body: { name: values.name, email: values.email, password: values.password, roles: [values.role], access } });
      return;
    }
    const patch: Omit<UserPatch, "expected_revision"> = {};
    if (edits.has("name")) patch.name = values.name;
    if (edits.has("role")) patch.roles = [values.role];
    // Leaving admin is the one role change that needs an access decision; the form shows the access it will get.
    const demoted = server.role === "admin" && values.role !== "admin";
    if (values.role !== "admin" && (edits.has("mode") || edits.has("application_ids") || demoted)) patch.access = access;
    if (Object.keys(patch).length === 0) return onClose();
    update.run({ path: { userID: user.id }, body: { ...patch, expected_revision: revision } });
  });

  return (
    <form onSubmit={(event) => void onSubmit(event)} noValidate className="flex min-h-full flex-col">
      <fieldset disabled={!editable || busy} className="grid min-w-0 gap-5 p-5">
        {incoming ? <Notice tone="warn">{t.common.changedElsewhere}</Notice> : null}
        {self ? <Notice>{t.users.selfLocked}</Notice> : null}
        <Field label={t.users.nameLabel} error={errors.name?.message}>
          {(props) => <Input {...props} {...form.register("name")} autoComplete="off" />}
        </Field>
        {user ? null : (
          <>
            <Field label={t.users.emailLabel} error={errors.email?.message}>
              {(props) => <Input {...props} {...form.register("email")} type="email" autoComplete="off" spellCheck={false} />}
            </Field>
            <Field label={t.users.initialPassword} hint={passwordHint(t)} error={errors.password?.message}>
              {(props) => <PasswordInput {...props} {...form.register("password")} autoComplete="new-password" />}
            </Field>
          </>
        )}
        <fieldset disabled={self} className="grid gap-5">
          <RolePicker control={form.control} />
          {role === "admin" ? (
            <div className="grid gap-1.5">
              <p className="text-sm font-medium">{t.users.access}</p>
              <p className="text-sm text-fg-muted">{t.users.adminsSeeAll}</p>
            </div>
          ) : (
            <AccessPicker control={form.control} />
          )}
        </fieldset>
      </fieldset>
      {editable ? (
        <div className="sticky bottom-0 mt-auto flex flex-wrap items-center gap-2 border-t bg-surface px-5 py-3">
          {user && !self ? (
            <span className="flex flex-wrap gap-1">
              {may("resetUserPassword") ? (
                <Button variant="ghost" disabled={busy} onClick={() => setDialog("reset")}>
                  <KeyRound />
                  {t.users.resetPassword}
                </Button>
              ) : null}
              {user.disabled_at ? (
                <Button
                  variant="ghost"
                  pending={status.isPending}
                  disabled={busy}
                  onClick={() => status.run({ path: { userID: user.id }, body: { disabled: false, expected_revision: user.revision } })}
                >
                  <UserCheck />
                  {t.users.enable}
                </Button>
              ) : (
                <Button variant="ghost" disabled={busy} onClick={() => setDialog("disable")}>
                  <UserX />
                  {t.users.disable}
                </Button>
              )}
              {may("deleteUser") ? (
                <Button variant="ghost" className="text-danger-text" disabled={busy} onClick={() => setDialog("delete")}>
                  <Trash2 />
                  {t.users.deleteUser}
                </Button>
              ) : null}
            </span>
          ) : null}
          <FormError form={form} inline />
          {status.isError ? <span className="text-sm text-danger-text">{errorMessage(status.error, t, lastAdmin(t))}</span> : null}
          <span className="ml-auto flex gap-2">
            <Button variant="ghost" onClick={() => guard.confirm(onClose)} disabled={busy}>
              {t.common.cancel}
            </Button>
            <Button type="submit" variant="primary" pending={saving} disabled={busy || (Boolean(user) && changed.size === 0)}>
              {user ? t.common.saveChanges : t.users.addUser}
            </Button>
          </span>
        </div>
      ) : null}
      {guard.dialog}
      {user ? (
        <>
          <ResetPasswordDialog user={user} open={dialog === "reset"} onOpenChange={(open) => setDialog(open ? "reset" : null)} />
          <ConfirmDialog
            open={dialog === "disable"}
            onOpenChange={(open) => setDialog(open ? "disable" : null)}
            title={t.users.disableTitle(user.name)}
            description={t.users.disableBody}
            confirmLabel={t.users.disable}
            errors={lastAdmin(t)}
            onConfirm={() => status.runAsync({ path: { userID: user.id }, body: { disabled: true, expected_revision: user.revision } })}
          />
          <ConfirmDialog
            open={dialog === "delete"}
            onOpenChange={(open) => setDialog(open ? "delete" : null)}
            title={t.users.deleteTitle(user.name)}
            description={t.users.deleteBody}
            confirmLabel={t.users.deleteUser}
            errors={lastAdmin(t)}
            onConfirm={() => remove.runAsync({ path: { userID: user.id } })}
          />
        </>
      ) : null}
    </form>
  );
}

function RolePicker({ control }: { control: Control<FormValues> }) {
  const { t } = useI18n();
  const name = useId();
  return (
    <Controller
      control={control}
      name="role"
      render={({ field, fieldState }) => (
        <fieldset className="grid gap-2" aria-invalid={fieldState.error ? true : undefined} aria-describedby={fieldState.error ? `${name}-error` : undefined}>
          <legend className="mb-1.5 text-sm font-medium">{t.users.role}</legend>
          {roles.map((role: Role) => (
            <label
              key={role}
              className="flex cursor-pointer items-start gap-3 rounded-md border p-3 has-checked:border-accent has-checked:bg-accent-soft has-disabled:cursor-default has-disabled:opacity-60"
            >
              <input
                type="radio"
                name={name}
                value={role}
                checked={field.value === role}
                onChange={() => field.onChange(role)}
                onBlur={field.onBlur}
                className="mt-0.5 accent-accent"
              />
              <span className="grid gap-0.5">
                <span className="text-sm font-medium">{t.users.roles[role]}</span>
                <span className="text-xs text-fg-muted">{t.users.roleHints[role]}</span>
              </span>
            </label>
          ))}
          <FieldProblem id={`${name}-error`} error={fieldState.error} />
        </fieldset>
      )}
    />
  );
}

function AccessPicker({ control }: { control: Control<FormValues> }) {
  const { t } = useI18n();
  const applications = useApplications();
  const mode = useWatch({ control, name: "mode" });
  const id = useId();
  return (
    <div className="grid gap-2">
      <p className="text-sm font-medium">{t.users.access}</p>
      <Controller
        control={control}
        name="mode"
        render={({ field, fieldState }) => (
          <>
            <Segmented
              label={t.users.access}
              aria-invalid={fieldState.error ? true : undefined}
              aria-describedby={fieldState.error ? `${id}-mode` : undefined}
              value={field.value}
              onValueChange={field.onChange}
              options={[
                { value: "all", label: t.users.accessModes.all },
                { value: "selected", label: t.users.accessModes.selected },
              ]}
            />
            <FieldProblem id={`${id}-mode`} error={fieldState.error} />
          </>
        )}
      />
      {mode === "selected" ? (
        <Controller
          control={control}
          name="application_ids"
          render={({ field, fieldState }) => (
            <div className="grid gap-1">
              <ul
                className="grid max-h-64 gap-0.5 overflow-y-auto rounded-md border p-1"
                aria-label={t.users.access}
                aria-describedby={fieldState.error ? `${id}-applications` : undefined}
              >
                {applications.map((app) => (
                  <li key={app.id}>
                    <label className="flex cursor-pointer items-center gap-2.5 rounded px-2 py-1.5 text-sm hover:bg-surface-2">
                      <Checkbox
                        checked={field.value.includes(app.id)}
                        onCheckedChange={(checked) =>
                          field.onChange(
                            applications.filter((other) => (other.id === app.id ? checked : field.value.includes(other.id))).map((other) => other.id),
                          )
                        }
                      />
                      <span className="truncate">{app.name}</span>
                    </label>
                  </li>
                ))}
              </ul>
              {field.value.length === 0 ? <p className="text-xs text-fg-subtle">{t.users.noneSelected}</p> : null}
              <FieldProblem id={`${id}-applications`} error={fieldState.error} />
            </div>
          )}
        />
      ) : null}
    </div>
  );
}
