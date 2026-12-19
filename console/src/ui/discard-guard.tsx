import { useBlocker } from "@tanstack/react-router";
import { useRef, useState } from "react";
import { useI18n } from "@/i18n";
import { ConfirmDialog } from "./dialog";

/**
 * Asks before unsaved edits are thrown away, whether by leaving the page (links, back, reload, closing the tab) or by
 * the form's own Discard. `confirm(discard)` runs `discard` at once when nothing is dirty.
 */
export function useDiscardGuard(dirty: boolean, description?: string) {
  const { t } = useI18n();
  const blocker = useBlocker({ shouldBlockFn: () => dirty, enableBeforeUnload: () => dirty, withResolver: true });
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
        } else discard?.();
      }}
    />
  );
  return { confirm, dialog };
}
