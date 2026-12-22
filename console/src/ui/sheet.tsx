import { Modal as D } from "./modal";
import { ChevronDown, ChevronUp, SearchX, X } from "lucide-react";
import { Fragment, type ReactNode } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Button, IconButton } from "./button";
import { useLetterKeys } from "@/lib/use-hotkey";
import { DismissSlot, useDismissal, useOpening } from "./overlay";
import { EmptyState, ErrorState, Skeleton } from "./states";

type SheetProps = {
  open: boolean;
  onOpenChange: (open: boolean) => unknown;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  /** What the sheet shows. Moving to another starts at its top. */
  subject?: string;
};

/**
 * A right-hand panel for details. It is a modal dialog: focus moves in and is trapped, Escape and the backdrop close
 * it (after asking a form inside that has unsaved edits), and focus returns to the row that opened it. What it holds is
 * a SheetBody, and a SheetFooter when something can be done.
 */
export function Sheet({ open, onOpenChange, title, description, actions, children, className, subject }: SheetProps) {
  const { t } = useI18n();
  const { slot, request } = useDismissal(() => onOpenChange(false));
  const opening = useOpening(open);
  const change = (next: boolean) => (next ? onOpenChange(true) : request());
  return (
    <D.Root open={open} onOpenChange={change}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-40 bg-black/30 data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=closed]:animate-out data-[state=closed]:fade-out-0" />
        <D.Content
          className={cn(
            "fixed inset-y-0 right-0 z-40 flex w-full max-w-2xl flex-col border-l border-border bg-surface shadow-pop outline-none",
            "data-[state=open]:animate-in data-[state=open]:slide-in-from-right-8 data-[state=open]:fade-in-0",
            "data-[state=closed]:animate-out data-[state=closed]:slide-out-to-right-8 data-[state=closed]:fade-out-0",
            className,
          )}
        >
          <header className="flex items-start gap-3 border-b border-border px-5 py-4">
            <div className="grid min-w-0 flex-1 gap-1">
              <D.Title className="line-clamp-2 text-base font-semibold break-words">{title}</D.Title>
              {description ? (
                <D.Description className="text-sm text-fg-muted">{description}</D.Description>
              ) : (
                <D.Description className="sr-only">{title}</D.Description>
              )}
            </div>
            {actions}
            <D.Close asChild>
              <Button variant="ghost" size="icon-sm" aria-label={t.common.close}>
                <X />
              </Button>
            </D.Close>
          </header>
          <div key={subject} className="flex min-h-0 flex-1 flex-col overflow-y-auto">
            <DismissSlot.Provider value={slot}>
              <Fragment key={opening}>{children}</Fragment>
            </DismissSlot.Provider>
          </div>
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}

/** Moves a sheet along the list it was opened from, by button or by key. A direction with nothing in it has no handler. */
export function SheetSteps({ previous, next }: { previous: Step; next: Step }) {
  useLetterKeys({ k: previous.go, j: next.go });
  return (
    <div className="flex items-center">
      <IconButton label={previous.label} onClick={previous.go} disabled={!previous.go}>
        <ChevronUp />
      </IconButton>
      <IconButton label={next.label} onClick={next.go} disabled={!next.go}>
        <ChevronDown />
      </IconButton>
    </div>
  );
}

type Step = { label: string; go: (() => void) | undefined };

/** What a sheet says, inset the same in every one. */
export function SheetBody({ children, className }: { children: ReactNode; className?: string }) {
  return <div className={cn("grid min-w-0 gap-6 p-5", className)}>{children}</div>;
}

/** What can be done, at the bottom and in view however long the body is. */
export function SheetFooter({ children }: { children: ReactNode }) {
  return <footer className="sticky bottom-0 z-10 mt-auto flex flex-wrap items-center gap-2 border-t bg-surface px-5 py-3">{children}</footer>;
}

/** A titled part of a sheet's body. */
export function SheetSection({ title, children }: { title: ReactNode; children: ReactNode }) {
  return (
    <section className="grid gap-2">
      <h3 className="text-sm font-semibold">{title}</h3>
      {children}
    </section>
  );
}

/** What a sheet shows until it has its subject: that it is loading, that it could not load, or that there is no such thing. */
export function SheetPlaceholder({ query, gone }: { query: { isLoadingError: boolean; error: unknown; refetch: () => unknown }; gone: boolean }) {
  const { t } = useI18n();
  if (gone) return <EmptyState icon={SearchX} title={t.errors.notFound} className="m-5" />;
  if (query.isLoadingError) return <ErrorState error={query.error} onRetry={() => void query.refetch()} className="m-5" />;
  return (
    <SheetBody className="gap-3">
      <Skeleton className="h-5 w-40" />
      <Skeleton className="h-40" />
    </SheetBody>
  );
}
