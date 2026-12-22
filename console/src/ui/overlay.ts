// What dialogs and sheets share: how they are dismissed, what they show while closing, where focus returns, and
// that a form inside submits only itself.
import { createContext, type FormEvent, type RefObject, useContext, useEffect, useRef, useState } from "react";

/**
 * Runs `dismiss` once the operator agrees (at once when there is nothing to lose). What `dismiss` returns is passed
 * back, so a close that navigates hands its navigation's promise to whoever waits for the close.
 */
export type ConfirmDismiss = (dismiss: () => unknown) => unknown;

/**
 * Provided by a Dialog or Sheet to what it holds. Content registers how to ask before the container is dismissed by
 * Escape, the backdrop or the close button: useDiscardGuard asks about unsaved edits, DialogContent holds a busy dialog
 * open. So every guarded form is guarded however its container closes.
 */
export const DismissSlot = createContext<Set<ConfirmDismiss> | null>(null);

export function useConfirmDismiss(confirm: ConfirmDismiss) {
  const slot = useContext(DismissSlot);
  useEffect(() => {
    if (!slot) return;
    slot.add(confirm);
    return () => void slot.delete(confirm);
  });
}

/** Dismisses once everything registered agrees, asking one after another. */
export function useDismissal(dismiss: () => unknown) {
  const [slot] = useState(() => new Set<ConfirmDismiss>());
  const request = () => [...slot].reduceRight<() => unknown>((next, confirm) => () => confirm(next), dismiss)();
  return { slot, request };
}

/**
 * Reported by what a dialog shows when Radix unmounts it, after its closing animation: the dialog then unmounts what it
 * holds, so a closed dialog runs no queries, keeps no edits or secrets, and blocks no navigation.
 */
export const ExitSlot = createContext<{ entered: () => void; exited: () => void } | null>(null);

export function useExitSignal() {
  const slot = useContext(ExitSlot);
  useEffect(() => {
    slot?.entered();
    return () => slot?.exited();
  }, [slot]);
}

/**
 * Counts openings, for keying what a dialog or sheet holds: each opening mounts it afresh, so nothing typed or chosen
 * in an earlier opening (or a write's outcome) is left behind, and no component has to reset its own state on close.
 * The count changes only when opening, so the content stays mounted while its closing animation plays.
 */
export function useOpening(open: boolean): number {
  const [seen, setSeen] = useState({ open, count: 0 });
  if (seen.open !== open) setSeen({ open, count: open ? seen.count + 1 : seen.count });
  return seen.count;
}

/**
 * The latest non-null value: what a dialog or sheet opened for a subject keeps showing while it animates closed after
 * the subject is cleared. Any value works, including an object built during render.
 */
export function useLastShown<T>(value: T | null | undefined): T | undefined {
  const last = useRef(value ?? undefined);
  if (value != null) last.current = value;
  return last.current;
}

const firstField = ":is(input, textarea, select, [role=combobox]):not(:disabled, [readonly], [hidden], [type=hidden])";

/**
 * Props for the content element. Focus goes to the first field of what opened, and back to the element that had it when the dialog or sheet opened (if it is
 * still there). A form inside submits only itself: React carries submit events through portals, so without this a
 * dialog's form would also submit the page form it was opened from.
 */
export function overlayContent(opener: RefObject<HTMLElement | null>) {
  return {
    onSubmit: (event: FormEvent) => event.stopPropagation(),
    onOpenAutoFocus: (event: Event) => {
      const active = document.activeElement;
      opener.current = active instanceof HTMLElement && active !== document.body ? active : null;
      // Where typing starts. With nothing to fill in, the surface itself, so a reader hears its title and no button
      // looks chosen; the close button, first in the order of the page, is never what someone opened it for.
      event.preventDefault();
      const surface = event.currentTarget;
      if (surface instanceof HTMLElement) (surface.querySelector<HTMLElement>(firstField) ?? surface).focus();
    },
    onCloseAutoFocus: (event: Event) => {
      event.preventDefault();
      // Back to what opened it, or to the page when that is gone, was never focusable (a deep link, a plain cell), or
      // can no longer take focus (disabled or made inert by a refresh while the overlay was open).
      opener.current?.focus();
      if (!opener.current?.isConnected || document.activeElement !== opener.current) document.getElementById("main")?.focus();
    },
  };
}
