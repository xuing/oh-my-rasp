import { Link, useRouter, type ErrorComponentProps } from "@tanstack/react-router";
import { Compass } from "lucide-react";
import { useI18n } from "@/i18n";
import { Button } from "@/ui/button";
import { Page } from "@/ui/page";
import { EmptyState, ErrorState, Skeleton } from "@/ui/states";

export function RoutePending() {
  return (
    <Page aria-busy>
      <Skeleton className="h-7 w-48" />
      <Skeleton className="h-4 w-96 max-w-full" />
      <Skeleton className="h-64 w-full" />
    </Page>
  );
}

export function RouteError({ error, reset }: ErrorComponentProps) {
  const router = useRouter();
  const retry = () => {
    reset();
    void router.invalidate();
  };
  return (
    <Page>
      <ErrorState error={error} onRetry={retry} />
    </Page>
  );
}

export function NotFound() {
  const { t } = useI18n();
  return (
    <Page>
      <EmptyState
        icon={Compass}
        title={t.notFound.title}
        description={t.notFound.body}
        action={
          <Button asChild variant="secondary">
            <Link to="/">{t.notFound.home}</Link>
          </Button>
        }
      />
    </Page>
  );
}
