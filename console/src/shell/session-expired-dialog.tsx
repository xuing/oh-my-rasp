import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { meQuery } from "@/api/me";
import { useI18n } from "@/i18n";
import { useSession } from "@/lib/session";
import { passwordError, useSignIn } from "@/routes/login";
import { useSignOut } from "./user-menu";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Notice } from "@/ui/states";
import { FormFooter } from "@/ui/form-footer";

const schema = z.object({ password: z.string().min(1) });

/** Shown over the current page when the server ends the session; signing in again keeps the page and its unsaved input. */
export function SessionExpiredDialog() {
  return (
    <Dialog open={useSession().kind === "expired"}>
      <SignInAgain />
    </Dialog>
  );
}

function SignInAgain() {
  const { t } = useI18n();
  const email = useQueryClient().getQueryData(meQuery().queryKey)?.user.email ?? "";
  const form = useForm({ resolver: zodResolver(schema), defaultValues: { password: "" } });
  const signIn = useSignIn(form.setError);
  const signOut = useSignOut();
  const submit = form.handleSubmit(({ password }) => signIn.run({ body: { email, password } }));

  return (
    <DialogContent
      dismissible={false}
      busy={signIn.isPending}
      title={t.auth.expiredTitle}
      description={t.auth.expiredBody(email)}
      footer={<FormFooter form="session-expired" submit={t.auth.signIn} cancel={t.auth.otherAccount} onCancel={signOut} pending={signIn.isPending} />}
    >
      <form id="session-expired" onSubmit={submit} noValidate className="grid gap-4">
        <input type="email" value={email} readOnly hidden autoComplete="username" />
        <Field label={t.auth.password} error={passwordError(t, form.formState.errors.password)}>
          {(control) => <Input {...control} {...form.register("password")} type="password" autoComplete="current-password" />}
        </Field>
        {signIn.formError ? <Notice tone="danger">{signIn.formError}</Notice> : null}
      </form>
    </DialogContent>
  );
}
