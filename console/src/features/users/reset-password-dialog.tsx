import { zodResolver } from "@hookform/resolvers/zod";
import { useMemo } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { errorMessage } from "@/api/errors";
import { resetUserPasswordMutation } from "@/api/gen/@tanstack/react-query.gen";
import type { User } from "@/api/gen/types.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { applyFieldErrors } from "@/lib/form";
import { passwordSchema } from "@/lib/password";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Notice } from "@/ui/states";
import { toast } from "@/ui/toaster";

export function ResetPasswordDialog({ user, open, onOpenChange }: { user: User; open: boolean; onOpenChange: (open: boolean) => void }) {
  const { t } = useI18n();
  const schema = useMemo(() => z.object({ password: passwordSchema(t) }), [t]);
  const form = useForm<{ password: string }>({ resolver: zodResolver(schema), defaultValues: { password: "" } });
  const reset = useAction({
    ...resetUserPasswordMutation(),
    onSuccess: () => {
      toast.success(t.users.resetDone(user.name));
      close(false);
    },
    onError: (error) => applyFieldErrors(form, error, t),
  });

  function close(next: boolean) {
    if (!next) {
      form.reset();
      reset.reset();
    }
    onOpenChange(next);
  }

  const submit = form.handleSubmit(({ password }) => reset.run({ path: { userID: user.id }, body: { password } }));
  const { errors } = form.formState;
  const id = `reset-password-${user.id}`;
  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent
        title={t.users.resetTitle(user.name)}
        description={t.users.resetBody}
        footer={
          <>
            <Button onClick={() => close(false)}>{t.common.cancel}</Button>
            <Button type="submit" form={id} variant="primary" pending={reset.isPending}>
              {t.users.resetPassword}
            </Button>
          </>
        }
      >
        <form id={id} onSubmit={(event) => void submit(event)} noValidate className="grid gap-4">
          <Field label={t.users.newPassword} hint={t.shell.passwordHint} error={errors.password?.message}>
            {(control) => <Input {...control} {...form.register("password")} type="password" autoComplete="new-password" />}
          </Field>
          {reset.isError && !errors.password ? <Notice tone="danger">{errorMessage(reset.error, t)}</Notice> : null}
        </form>
      </DialogContent>
    </Dialog>
  );
}
