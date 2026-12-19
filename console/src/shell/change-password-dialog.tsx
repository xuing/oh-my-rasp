import { zodResolver } from "@hookform/resolvers/zod";
import { useMemo } from "react";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { errorMessage } from "@/api/errors";
import { changeOwnPasswordMutation } from "@/api/gen/@tanstack/react-query.gen";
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

export function ChangePasswordDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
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
  const change = useAction({
    ...changeOwnPasswordMutation(),
    onSuccess: () => {
      toast.success(t.shell.passwordChanged);
      close(false);
    },
    onError: (error) => applyFieldErrors(form, error, t),
  });

  function close(next: boolean) {
    if (!next) {
      form.reset();
      change.reset();
    }
    onOpenChange(next);
  }

  const submit = form.handleSubmit(({ current_password, new_password }) => change.run({ body: { current_password, new_password } }));
  const { errors } = form.formState;
  const unmatched = change.isError && Object.keys(errors).length === 0;

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent
        title={t.shell.changePassword}
        footer={
          <>
            <Button onClick={() => close(false)}>{t.common.cancel}</Button>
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
          <Field label={t.shell.newPassword} hint={t.shell.passwordHint} error={errors.new_password?.message}>
            {(control) => <Input {...control} {...form.register("new_password")} type="password" autoComplete="new-password" />}
          </Field>
          <Field label={t.shell.confirmPassword} error={errors.confirm?.message}>
            {(control) => <Input {...control} {...form.register("confirm")} type="password" autoComplete="new-password" />}
          </Field>
          {unmatched ? <Notice tone="danger">{errorMessage(change.error, t)}</Notice> : null}
        </form>
      </DialogContent>
    </Dialog>
  );
}
