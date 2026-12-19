import { Dialog as D } from "radix-ui";
import { X } from "lucide-react";
import { Fragment, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { useI18n } from "@/i18n";
import { cn } from "@/lib/cn";
import { type ErrorOverrides, errorMessage } from "@/api/errors";
import { Button } from "./button";
import { DismissSlot, ExitSlot, overlayContent, useConfirmDismiss, useDismissal, useExitSignal, useLastShown, useOpening } from "./overlay";
import { Input } from "./input";

/**
 * A modal dialog. Its children are mounted from each opening until the closing animation ends, and only then: keep a
 * dialog's state (form, chosen options, the write and its outcome, a value to show while closing) in a component inside
 * it, never beside it, and it is gone once the dialog is. Escape, the backdrop and the close button first ask a form
 * inside that has unsaved edits, and do nothing while the content is busy.
 */
export function Dialog({ open, onOpenChange, children }: { open: boolean; onOpenChange?: (open: boolean) => unknown; children: ReactNode }) {
  const { slot, request } = useDismissal(() => onOpenChange?.(false));
  const opening = useOpening(open);
  const [mounted, setMounted] = useState(open);
  if (open && !mounted) setMounted(true);
  const showing = useRef(0);
  const isOpen = useRef(open);
  isOpen.current = open;
  const exit = useMemo(
    () => ({
      entered: () => void showing.current++,
      exited: () => {
        showing.current--;
        if (!isOpen.current && showing.current === 0) setMounted(false);
      },
    }),
    [],
  );
  // Children that show nothing have no closing animation to wait for.
  useEffect(() => {
    if (!open && showing.current === 0) setMounted(false);
  }, [open]);
  return (
    <D.Root open={open} onOpenChange={(next) => (next ? onOpenChange?.(true) : request())}>
      <DismissSlot.Provider value={slot}>
        <ExitSlot.Provider value={exit}>{mounted ? <Fragment key={opening}>{children}</Fragment> : null}</ExitSlot.Provider>
      </DismissSlot.Provider>
    </D.Root>
  );
}

/**
 * A dialog about one subject (a change to confirm, an environment to edit, a secret to reveal): open while there is
 * one, still showing it while closing, and holding it no longer than its content is mounted.
 */
export function SubjectDialog<T>({
  subject,
  onOpenChange,
  children,
}: {
  subject: T | null | undefined;
  onOpenChange: (open: boolean) => void;
  children: (subject: T) => ReactNode;
}) {
  return (
    <Dialog open={subject != null} onOpenChange={onOpenChange}>
      <Held value={subject}>{children}</Held>
    </Dialog>
  );
}

function Held<T>({ value, children }: { value: T | null | undefined; children: (value: T) => ReactNode }) {
  const shown = useLastShown(value);
  return shown === undefined ? null : children(shown);
}

/** Inside the content Radix unmounts once its closing animation ends. */
function ExitSignal() {
  useExitSignal();
  return null;
}

const overlay =
  "fixed inset-0 z-50 bg-black/40 backdrop-blur-[2px] data-[state=open]:animate-in data-[state=open]:fade-in-0 " +
  "data-[state=closed]:animate-out data-[state=closed]:fade-out-0";

type ContentProps = {
  title: ReactNode;
  description?: ReactNode;
  children?: ReactNode;
  footer?: ReactNode;
  className?: string;
  /** False keeps the dialog open on Escape and outside clicks, and hides the close button. */
  dismissible?: boolean;
  /**
   * A write is running: the dialog stays open, so its outcome is seen, until it settles, and its body is disabled, so
   * nothing is typed into a form whose answer is about to replace or close it.
   */
  busy?: boolean;
};

const keepOpen = (event: Event) => event.preventDefault();

export function DialogContent({ title, description, children, footer, className, dismissible = true, busy = false }: ContentProps) {
  const { t } = useI18n();
  const opener = useRef<HTMLElement | null>(null);
  useConfirmDismiss((dismiss) => (busy ? undefined : dismiss()));
  return (
    <D.Portal>
      <D.Overlay className={overlay} />
      <D.Content
        {...overlayContent(opener)}
        aria-modal
        onEscapeKeyDown={dismissible ? undefined : keepOpen}
        onPointerDownOutside={dismissible ? undefined : keepOpen}
        onInteractOutside={dismissible ? undefined : keepOpen}
        className={cn(
          "fixed top-1/2 left-1/2 z-50 flex max-h-[calc(100dvh-2rem)] w-[calc(100vw-2rem)] max-w-lg -translate-x-1/2 -translate-y-1/2 flex-col",
          "rounded-xl border border-border bg-surface shadow-pop",
          "data-[state=open]:animate-in data-[state=open]:fade-in-0 data-[state=open]:zoom-in-98",
          "data-[state=closed]:animate-out data-[state=closed]:fade-out-0 data-[state=closed]:zoom-out-98",
          className,
        )}
      >
        <ExitSignal />
        <div className="flex items-start justify-between gap-4 px-5 pt-5">
          <div className="grid gap-1">
            <D.Title className="text-base font-semibold text-fg">{title}</D.Title>
            {description ? (
              <D.Description className="text-sm text-fg-muted">{description}</D.Description>
            ) : (
              <D.Description className="sr-only">{title}</D.Description>
            )}
          </div>
          {dismissible ? (
            <D.Close asChild>
              <Button variant="ghost" size="icon-sm" aria-label={t.common.close} className="-mt-1 -mr-2" disabled={busy}>
                <X />
              </Button>
            </D.Close>
          ) : null}
        </div>
        {children ? (
          <fieldset disabled={busy} className="min-h-0 min-w-0 overflow-y-auto px-5 pt-4 pb-1">
            {children}
          </fieldset>
        ) : null}
        {footer ? <div className="flex flex-wrap justify-end gap-2 px-5 pt-4 pb-5">{footer}</div> : <div className="h-5" />}
      </D.Content>
    </D.Portal>
  );
}

type ConfirmProps = {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  title: ReactNode;
  /** What will happen, to what, and to how many: the blast radius in plain words. */
  description: ReactNode;
  confirmLabel: string;
  tone?: "danger" | "primary";
  /** When set, the user must type this exact text before confirming. */
  confirmPhrase?: string;
  /** Holds the confirm button while what it would act on is no longer what the dialog showed; say why in `children`. */
  disabled?: boolean;
  onConfirm: () => Promise<unknown>;
  /** Sentences for errors this action can expect, such as `conflict` when something still depends on the target. */
  errors?: ErrorOverrides;
  children?: ReactNode;
};

/** A confirmation that stays open while the action runs and shows its error inline. */
export function ConfirmDialog({ open, onOpenChange, ...body }: ConfirmProps) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <Confirmation {...body} close={() => onOpenChange(false)} />
    </Dialog>
  );
}

function Confirmation({
  title,
  description,
  confirmLabel,
  tone = "danger",
  confirmPhrase,
  disabled = false,
  onConfirm,
  errors,
  children,
  close,
}: Omit<ConfirmProps, "open" | "onOpenChange"> & { close: () => void }) {
  const { t } = useI18n();
  const [pending, setPending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [typed, setTyped] = useState("");
  const running = useRef(false);

  const confirm = async () => {
    if (running.current || disabled) return;
    running.current = true;
    setPending(true);
    setError(null);
    try {
      await onConfirm();
      close();
    } catch (e) {
      setError(errorMessage(e, t, errors));
    } finally {
      running.current = false;
      setPending(false);
    }
  };

  const blocked = disabled || (confirmPhrase !== undefined && typed !== confirmPhrase);
  return (
    <DialogContent
      title={title}
      description={description}
      busy={pending}
      footer={
        <>
          <Button onClick={close} disabled={pending}>
            {t.common.cancel}
          </Button>
          <Button variant={tone} pending={pending} disabled={blocked} onClick={confirm}>
            {confirmLabel}
          </Button>
        </>
      }
    >
      <div className="grid gap-3">
        {children}
        {confirmPhrase !== undefined ? (
          <label className="grid gap-1.5 text-sm text-fg-muted">
            <span>{t.common.typeToConfirm(confirmPhrase)}</span>
            <Input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" spellCheck={false} />
          </label>
        ) : null}
        {error ? (
          <p role="alert" className="rounded-md bg-danger/10 px-3 py-2 text-sm text-danger-text">
            {error}
          </p>
        ) : null}
      </div>
    </DialogContent>
  );
}
