import { deleteEventsMutation, restoreEventsMutation } from "@/api/gen/@tanstack/react-query.gen";
import { useAction } from "@/api/use-action";
import { useI18n } from "@/i18n";
import { useBulkToast } from "@/ui/toaster";

/**
 * Moving events to the bin and back, said the same way wherever it starts, the list or an event's sheet: a move offers
 * Undo, which restores exactly what moved. `settled` runs after either succeeds.
 */
export function useBinActions(settled?: () => void) {
  const { t } = useI18n();
  const announce = useBulkToast();
  const restore = useAction(
    {
      ...restoreEventsMutation(),
      onSuccess: (report) => {
        settled?.();
        announce(report.ids, t.threats.restored);
      },
    },
    "toast",
  );
  const remove = useAction(
    {
      ...deleteEventsMutation(),
      onSuccess: (report) => {
        settled?.();
        announce(report.ids, t.threats.moved, { action: { label: t.threats.undo, onClick: () => restore.run({ body: { ids: report.ids } }) } });
      },
    },
    "toast",
  );
  return { remove, restore };
}
