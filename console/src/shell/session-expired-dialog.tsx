import { zodResolver } from "@hookform/resolvers/zod";
import { useQueryClient } from "@tanstack/react-query";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { errorMessage } from "@/api/errors";
import { meQuery } from "@/api/me";
import { useI18n } from "@/i18n";
import { useSession } from "@/lib/session";
import { useSignIn } from "@/routes/login";
import { useSignOut } from "./user-menu";
import { Button } from "@/ui/button";
import { Dialog, DialogContent } from "@/ui/dialog";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Notice } from "@/ui/states";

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
  const signIn = useSignIn();
  const signOut = useSignOut();
  const submit = form.handleSubmit(({ password }) => signIn.run({ body: { email, password } }));

  return (
    <DialogContent
      dismissible={false}
      title={t.auth.expiredTitle}
      description={t.auth.expiredBody(email)}
      footer={
        <>
          <Button variant="ghost" onClick={signOut}>
            {t.auth.otherAccount}
          </Button>
          <Button type="submit" form="session-expired" variant="primary" pending={signIn.isPending}>
            {t.auth.signIn}
          </Button>
        </>
      }
    >
      <form id="session-expired" onSubmit={submit} noValidate className="grid gap-4">
        <input type="email" value={email} readOnly hidden autoComplete="username" />
        <Field label={t.auth.password} error={form.formState.errors.password && t.auth.passwordRequired}>
          {(control) => <Input {...control} {...form.register("password")} type="password" autoComplete="current-password" />}
        </Field>
        {signIn.isError ? <Notice tone="danger">{errorMessage(signIn.error, t)}</Notice> : null}
      </form>
    </DialogContent>
  );
}
