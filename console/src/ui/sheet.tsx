import { Dialog as D } from "radix-ui";
import { X } from "lucide-react";
import { Fragment, type ReactNode, useRef } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { Button } from "./button";
import { DismissSlot, overlayContent, useDismissal, useOpening } from "./overlay";

type SheetProps = {
  open: boolean;
  onOpenChange: (open: boolean) => unknown;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
};

/**
 * A right-hand panel for details. It is a modal dialog: focus moves in and is trapped, Escape and the backdrop close
 * it (after asking a form inside that has unsaved edits), and focus returns to the row that opened it.
 */
export function Sheet({ open, onOpenChange, title, description, actions, children, className }: SheetProps) {
  const { t } = useI18n();
  const { slot, request } = useDismissal(() => onOpenChange(false));
  const opener = useRef<HTMLElement | null>(null);
  const opening = useOpening(open);
  const change = (next: boolean) => (next ? onOpenChange(true) : request());
  return (
    <D.Root open={open} onOpenChange={change}>
      <D.Portal>
        <D.Overlay className="fixed inset-0 z-40 bg-black/30 data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=closed]:animate-out data-[state=closed]:fade-out-0" />
        <D.Content
          {...overlayContent(opener)}
          aria-modal
          className={cn(
            "fixed inset-y-0 right-0 z-40 flex w-full max-w-2xl flex-col border-l border-border bg-surface shadow-pop",
            "data-[state=open]:animate-in data-[state=open]:slide-in-from-right-8 data-[state=open]:fade-in-0",
            "data-[state=closed]:animate-out data-[state=closed]:slide-out-to-right-8 data-[state=closed]:fade-out-0",
            className,
          )}
        >
          <header className="flex items-start gap-3 border-b border-border px-5 py-4">
            <div className="grid min-w-0 flex-1 gap-1">
              <D.Title className="truncate text-base font-semibold">{title}</D.Title>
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
          <div className="min-h-0 flex-1 overflow-y-auto">
            <DismissSlot.Provider value={slot}>
              <Fragment key={opening}>{children}</Fragment>
            </DismissSlot.Provider>
          </div>
        </D.Content>
      </D.Portal>
    </D.Root>
  );
}
