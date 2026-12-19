import { zodResolver } from "@hookform/resolvers/zod";
import { createFileRoute, redirect, useNavigate } from "@tanstack/react-router";
import { useForm } from "react-hook-form";
import { z } from "zod";
import { errorMessage } from "@/api/errors";
import { loginMutation } from "@/api/gen/@tanstack/react-query.gen";
import { useAction } from "@/api/use-action";
import { zLoginRequest } from "@/api/gen/zod.gen";
import { useI18n } from "@/i18n";
import { internalPath } from "@/lib/internal-path";
import { beginSession, sessionState } from "@/lib/session";
import { Brand } from "@/shell/brand";
import { PreferenceMenus } from "@/shell/preferences";
import { Button } from "@/ui/button";
import { Field } from "@/ui/field";
import { Input } from "@/ui/input";
import { Notice } from "@/ui/states";

export const Route = createFileRoute("/login")({
  validateSearch: z.object({ redirect: internalPath.optional().catch(undefined) }),
  beforeLoad: ({ search }) => {
    if (sessionState().kind === "active") throw redirect({ href: search.redirect ?? "/", replace: true });
  },
  component: LoginPage,
});

type Credentials = z.infer<typeof zLoginRequest>;

export function useSignIn(onSignedIn?: () => void) {
  return useAction(
    {
      ...loginMutation(),
      onSuccess: ({ session }) => {
        beginSession({ token: session.token, userId: session.user_id, expiresAt: session.expires_at });
        onSignedIn?.();
      },
    },
    "inline",
  );
}

function LoginPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { redirect: target } = Route.useSearch();
  const signIn = useSignIn(() => void navigate({ href: target ?? "/", replace: true }));
  const form = useForm<Credentials>({ resolver: zodResolver(zLoginRequest), defaultValues: { email: "", password: "" } });
  const submit = form.handleSubmit((body) => signIn.run({ body }));

  return (
    <main className="relative grid min-h-dvh place-items-center bg-bg px-4 py-12">
      <div className="absolute top-3 right-3">
        <PreferenceMenus />
      </div>
      <div className="grid w-full max-w-sm gap-8">
        <div className="grid gap-5">
          <Brand />
          <div className="grid gap-1">
            <h1 className="text-xl font-semibold tracking-tight">{t.auth.title}</h1>
            <p className="text-sm text-fg-muted">{t.auth.subtitle}</p>
          </div>
        </div>
        <form onSubmit={submit} noValidate className="grid gap-4 rounded-xl border bg-surface p-5 shadow-raise">
          <Field label={t.auth.email} error={form.formState.errors.email && t.auth.emailRequired}>
            {(control) => (
              // eslint-disable-next-line jsx-a11y-x/no-autofocus -- signing in is the page's only task
              <Input {...control} {...form.register("email")} type="email" autoComplete="username" autoFocus />
            )}
          </Field>
          <Field label={t.auth.password} error={form.formState.errors.password && t.auth.passwordRequired}>
            {(control) => <Input {...control} {...form.register("password")} type="password" autoComplete="current-password" />}
          </Field>
          {signIn.isError ? <Notice tone="danger">{errorMessage(signIn.error, t)}</Notice> : null}
          <Button type="submit" pending={signIn.isPending} className="w-full">
            {t.auth.signIn}
          </Button>
        </form>
      </div>
    </main>
  );
}
