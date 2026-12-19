import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Button } from "./button";
import { ErrorState } from "./states";

type CursorList = {
  hasNextPage: boolean;
  isFetchingNextPage: boolean;
  isFetchNextPageError: boolean;
  error: unknown;
  fetchNextPage: () => Promise<unknown>;
};

/** The foot of a cursor-paged list: more while the server has more, and why when fetching it failed. */
export function LoadMore({ list, className }: { list: CursorList; className?: string }) {
  const { t } = useI18n();
  if (list.isFetchNextPageError) return <ErrorState error={list.error} onRetry={() => void list.fetchNextPage()} className={cn("py-4", className)} />;
  if (!list.hasNextPage) return null;
  return (
    <Button className={cn("mx-auto", className)} onClick={() => void list.fetchNextPage()} pending={list.isFetchingNextPage}>
      {t.common.loadMore}
    </Button>
  );
}
