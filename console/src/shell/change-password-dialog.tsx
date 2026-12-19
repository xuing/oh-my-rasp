import { zodResolver } from "@hookform/resolvers/zod";
import { useMemo } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { changeOwnPasswordMutation } from "@/api/gen/@tanstack/react-query.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors, type ErrorPlaces } from "@/lib/form";
import { passwordHint, passwordSchema } from "@/lib/password";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { toast } from "@/ui/toaster";
import { FormError } from "@/ui/form-error";

/** Where this form shows each server field error; any other is said at the form level. */
const errorPlaces: ErrorPlaces = {
  "/current_password": "current_password",
  "/new_password": "new_password",
};

export function ChangePasswordDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <ChangePasswordForm close={() => onOpenChange(false)} />
    </Dialog>
  );
}

function ChangePasswordForm({ close }: { close: () => void }) {
  const { t } = useI18n();
  const schema = useMemo(
    () =>
      z
        .object({ current_password: z.string().min(1, t.auth.passwordRequired), new_password: passwordSchema(t), confirm: z.string() })
        .refine((value) => value.new_password === value.confirm, { path: ["confirm"], message: t.shell.passwordsDiffer }),
    [t],
  );
  type Values = z.infer<typeof schema>;
  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: { current_password: "", new_password: "", confirm: "" } });
  const change = useAction(
    {
      ...changeOwnPasswordMutation(),
      onSuccess: () => {
        toast.success(t.shell.passwordChanged);
        close();
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );

  const submit = form.handleSubmit(({ current_password, new_password }) => change.run({ body: { current_password, new_password } }));
  const { errors } = form.formState;

  return (
    <DialogContent
      title={t.shell.changePassword}
      busy={change.isPending}
      footer={
        <>
          <Button onClick={close} disabled={change.isPending}>
            {t.common.cancel}
          </Button>
          <Button type="submit" form="change-password" variant="primary" pending={change.isPending}>
            {t.common.saveChanges}
          </Button>
        </>
      }
    >
      <form id="change-password" onSubmit={submit} noValidate className="grid gap-4">
        <Field label={t.shell.currentPassword} error={errors.current_password?.message}>
          {(control) => <Input {...control} {...form.register("current_password")} type="password" autoComplete="current-password" />}
        </Field>
        <Field label={t.shell.newPassword} hint={passwordHint(t)} error={errors.new_password?.message}>
          {(control) => <Input {...control} {...form.register("new_password")} type="password" autoComplete="new-password" />}
        </Field>
        <Field label={t.shell.confirmPassword} error={errors.confirm?.message}>
          {(control) => <Input {...control} {...form.register("confirm")} type="password" autoComplete="new-password" />}
        </Field>
        <FormError form={form} />
      </form>
    </DialogContent>
  );
}
