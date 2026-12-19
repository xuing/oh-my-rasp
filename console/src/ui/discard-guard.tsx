import { useBlocker } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { useI18n } from "@/i18n";
import { ConfirmDialog } from "./dialog";
import { useConfirmDismiss } from "./overlay";

/**
 * Asks before unsaved edits are thrown away, whether by leaving the page (links, back, reload, closing the tab), by
 * dismissing the dialog or sheet the form is in, or by the form's own Discard. `confirm(discard)` runs `discard` at
 * once when nothing is edited. Once the operator confirms, the navigation `discard` starts (closing a sheet is one) is
 * not asked about again. While `busy` (the edits are being saved) dismissing does nothing, so the save's outcome stays
 * in view, and navigation is let through, so the save's own success can leave.
 */
export function useDiscardGuard(edited: boolean, { busy = false, description }: { busy?: boolean; description?: string } = {}) {
  const { t } = useI18n();
  const dirty = edited && !busy;
  const confirmed = useRef(false);
  useEffect(() => {
    confirmed.current = false;
  }, [dirty]);
  const blocker = useBlocker({
    shouldBlockFn: () => {
      if (!confirmed.current) return dirty;
      confirmed.current = false;
      return false;
    },
    enableBeforeUnload: () => dirty,
    withResolver: true,
  });
  const [discard, setDiscard] = useState<(() => void) | null>(null);
  const proceeding = useRef(false);
  const confirm = (then: () => void) => {
    if (busy) return;
    if (dirty) setDiscard(() => then);
    else then();
  };
  useConfirmDismiss(confirm);
  const dialog = (
    <ConfirmDialog
      open={discard !== null || blocker.status === "blocked"}
      onOpenChange={(open) => {
        if (open) return;
        setDiscard(null);
        if (blocker.status === "blocked" && !proceeding.current) blocker.reset();
        proceeding.current = false;
      }}
      title={t.common.discardTitle}
      description={description ?? t.common.discardBody}
      confirmLabel={t.common.discard}
      onConfirm={async () => {
        if (blocker.status === "blocked") {
          proceeding.current = true;
          blocker.proceed();
        } else {
          confirmed.current = true;
          discard?.();
        }
      }}
    />
  );
  return { confirm, dialog };
}
