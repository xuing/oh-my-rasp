import { useBlocker } from "@tanstack/react-router";
import { useEffect, useRef, useState } from "react";
import { useI18n } from "@/i18n";
import { ConfirmDialog } from "./dialog";

/**
 * Asks before unsaved edits are thrown away, whether by leaving the page (links, back, reload, closing the tab) or by
 * the form's own Discard. `confirm(discard)` runs `discard` at once when nothing is dirty. Once the operator confirms,
 * the navigation `discard` starts (closing a sheet is one) is not asked about again.
 */
export function useDiscardGuard(dirty: boolean, description?: string) {
  const { t } = useI18n();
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
  const confirm = (then: () => void) => (dirty ? setDiscard(() => then) : then());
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
