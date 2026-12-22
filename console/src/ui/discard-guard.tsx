import { type ShouldBlockFn, useBlocker } from "@tanstack/react-router";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import { useI18n } from "@/i18n";
import { ConfirmDialog } from "./dialog";
import { useConfirmDismiss } from "./overlay";

type Move = Parameters<ShouldBlockFn>[0];

/**
 * The text of a list's search box (`q`) is committed once typing pauses, so it can land after a form was opened from
 * the list. It narrows the list behind the form and takes no form away.
 */
function onlySearches({ current, next }: Move) {
  const place = ({ pathname, search }: Move["next"]) => JSON.stringify([pathname, Object.entries({ ...search, q: undefined }).sort()]);
  return place(current) === place(next);
}

/**
 * Asks before unsaved edits are thrown away, whether by leaving the page (links, back, reload, closing the tab), by
 * dismissing the dialog or sheet the form is in, or by the form's own Discard. `confirm(discard)` runs `discard` at
 * once when nothing is edited; once the operator confirms, the navigation `discard` starts (closing a sheet is one) is
 * not asked about again. `leave(then)` is for a write that succeeded: the navigation `then` starts goes through
 * without asking, and its promise is awaited, so a write that leaves in its own onSuccess is gone before the refetch.
 * Nothing else lets navigation through: while `busy` (a write in flight) dismissing does nothing, so the outcome stays
 * in view, but leaving the page still asks, since a write that fails would take the edits with it. The wording is the
 * caller's when what would be lost is not an edit (a secret shown once).
 */
export function useDiscardGuard(
  edited: boolean,
  { busy = false, title, description, confirmLabel }: { busy?: boolean; title?: string; description?: string; confirmLabel?: string } = {},
) {
  const { t } = useI18n();
  // On while the navigation the operator or a successful write chose is under way.
  const leaving = useRef(false);
  // The blocker is registered once and reads the state as of the last commit: a function remade each render would be
  // registered in an effect, after the page already shows the edit or the write it guards, and a navigation in between
  // would ask the previous render.
  const current = useRef(edited);
  useLayoutEffect(() => {
    current.current = edited;
  });
  const blocks = useCallback(() => current.current && !leaving.current, []);
  const blocksMove = useCallback((move: Move) => blocks() && !onlySearches(move), [blocks]);
  const blocker = useBlocker({ shouldBlockFn: blocksMove, enableBeforeUnload: blocks, withResolver: true });
  const leave = async (then: () => unknown) => {
    leaving.current = true;
    try {
      await then();
    } finally {
      leaving.current = false;
    }
  };
  const [discard, setDiscard] = useState<(() => unknown) | null>(null);
  const confirm = (then: () => unknown) => {
    if (busy) return;
    if (edited) setDiscard(() => then);
    else return then();
  };
  useConfirmDismiss(confirm);
  const dialog = (
    <ConfirmDialog
      open={discard !== null || blocker.status === "blocked"}
      onOpenChange={(open) => {
        if (open) return;
        setDiscard(null);
        if (blocker.status === "blocked") blocker.reset();
      }}
      title={title ?? t.common.discardTitle}
      description={description ?? t.common.discardBody}
      confirmLabel={confirmLabel ?? t.common.discard}
      onConfirm={async () => {
        if (blocker.status === "blocked") blocker.proceed();
        else if (discard) await leave(discard);
      }}
    />
  );
  return { confirm, leave, dialog };
}
