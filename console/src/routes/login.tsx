import { zodResolver } from "@hookform/resolvers/zod";
import { createFileRoute, redirect, useNavigate } from "@tanstack/react-router";
import { type ErrorOption, type FieldError, useForm } from "react-hook-form";
import { z } from "zod";
import { ApiError, errorMessage } from "@/api/errors";
import { loginMutation } from "@/api/gen/@tanstack/react-query.gen";
import { useAction } from "@/api/use-action";
import { zLoginRequest } from "@/api/gen/zod.gen";
import { useI18n } from "@/i18n";
import type { Catalog } from "@/i18n/catalog";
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

const rejected = (error: unknown) => error instanceof ApiError && error.code === "invalid_credentials";

/**
 * Signs in from a password form. Credentials the server rejects are the password field's error, announced and focused
 * there and gone once the password changes; any other failure (a locked account, an unreachable server) is `formError`.
 */
export function useSignIn(setError: (name: "password", error: ErrorOption, options: { shouldFocus: boolean }) => void, onSignedIn?: () => void) {
  const { t } = useI18n();
  const signIn = useAction(
    {
      ...loginMutation(),
      onSuccess: ({ session }) => {
        beginSession({ token: session.token, userId: session.user_id, expiresAt: session.expires_at });
        onSignedIn?.();
      },
      onError: (error) => {
        if (rejected(error)) setError("password", { type: "server", message: errorMessage(error, t) }, { shouldFocus: true });
      },
    },
    "inline",
  );
  return { ...signIn, formError: signIn.isError && !rejected(signIn.error) ? errorMessage(signIn.error, t) : undefined };
}

/** The longest password the contract accepts; a longer one is refused before it is sent. */
const passwordMax = zLoginRequest.shape.password.maxLength;

/** The password field's error: what the server said about the credentials, that it is too long, or that it is empty. */
export function passwordError(t: Catalog, error: FieldError | undefined) {
  if (!error) return undefined;
  if (error.type === "server") return error.message;
  return error.type === "too_big" && passwordMax !== null ? t.validation.atMost(passwordMax) : t.auth.passwordRequired;
}

function LoginPage() {
  const { t } = useI18n();
  const navigate = useNavigate();
  const { redirect: target } = Route.useSearch();
  const form = useForm<Credentials>({ resolver: zodResolver(zLoginRequest), defaultValues: { email: "", password: "" } });
  const signIn = useSignIn(form.setError, () => void navigate({ href: target ?? "/", replace: true }));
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
          <Field label={t.auth.password} error={passwordError(t, form.formState.errors.password)}>
            {(control) => <Input {...control} {...form.register("password")} type="password" autoComplete="current-password" />}
          </Field>
          {signIn.formError ? <Notice tone="danger">{signIn.formError}</Notice> : null}
          <Button type="submit" pending={signIn.isPending} className="w-full">
            {t.auth.signIn}
          </Button>
        </form>
      </div>
    </main>
  );
}
