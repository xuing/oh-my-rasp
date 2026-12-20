import { zodResolver } from "@hookform/resolvers/zod";
import { useMemo } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { resetUserPasswordMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { User } from "@/api/gen/types.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors, type ErrorPlaces } from "@/lib/form";
import { passwordHint, passwordSchema } from "@/lib/password";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { toast } from "@/ui/toaster";
import { FormError } from "@/ui/form-error";
import { PasswordInput } from "@/ui/password-input";

/** Where this form shows each server field error; any other is said at the form level. */
const errorPlaces: ErrorPlaces = {
  "/password": "password",
};

export function ResetPasswordDialog({ user, open, onOpenChange }: { user: User; open: boolean; onOpenChange: (open: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <ResetPasswordForm user={user} close={() => onOpenChange(false)} />
    </Dialog>
  );
}

function ResetPasswordForm({ user, close }: { user: User; close: () => void }) {
  const { t } = useI18n();
  const schema = useMemo(() => z.object({ password: passwordSchema(t) }), [t]);
  const form = useForm<{ password: string }>({ resolver: zodResolver(schema), defaultValues: { password: "" } });
  const reset = useAction(
    {
      ...resetUserPasswordMutation(),
      onSuccess: () => {
        toast.success(t.users.resetDone(user.name));
        close();
      },
      onError: (error) => applyFieldErrors(form, error, t, errorPlaces),
    },
    "inline",
  );

  const submit = form.handleSubmit(({ password }) => reset.run({ path: { userID: user.id }, body: { password, expected_revision: user.revision } }));
  const { errors } = form.formState;
  const id = `reset-password-${user.id}`;
  return (
    <DialogContent
      title={t.users.resetTitle(user.name)}
      description={t.users.resetBody}
      busy={reset.isPending}
      footer={
        <>
          <Button onClick={close} disabled={reset.isPending}>
            {t.common.cancel}
          </Button>
          <Button type="submit" form={id} variant="primary" pending={reset.isPending}>
            {t.users.resetPassword}
          </Button>
        </>
      }
    >
      <form id={id} onSubmit={(event) => void submit(event)} noValidate className="grid gap-4">
        <Field label={t.users.newPassword} hint={passwordHint(t)} error={errors.password?.message}>
          {(control) => <PasswordInput {...control} {...form.register("password")} autoComplete="new-password" />}
        </Field>
        <FormError form={form} />
      </form>
    </DialogContent>
  );
}
