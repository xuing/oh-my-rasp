import { type ExternalToast, Toaster as Sonner, toast } from "sonner";
import { useI18n } from "@/i18n";
import { useTheme } from "@/lib/theme";

export { toast };

/**
 * Says how many of the selected things an action changed. The server skips those that are gone, or that somebody else
 * changed first, so the number can be smaller than the selection, and it can be none.
 */
export function useBulkToast() {
  const { t } = useI18n();
  return (changed: readonly string[], message: (count: number) => string, options?: ExternalToast) =>
    changed.length > 0 ? toast.success(message(changed.length), options) : toast.info(t.common.nothingChanged);
}

export function Toaster() {
  const { resolved } = useTheme();
  return (
    <Sonner
      theme={resolved}
      position="top-center"
      // Below the top bar, and away from the buttons that end a form.
      offset={60}
      mobileOffset={60}
      // A modal surface turns off pointer events outside itself; notifications sit above every surface and stay usable.
      style={{ pointerEvents: "auto" }}
      closeButton
      toastOptions={{
        classNames: {
          toast: "!rounded-lg !border !border-border !bg-surface !text-fg !shadow-pop !font-sans",
          description: "!text-fg-muted",
          error: "!border-danger/40",
          success: "!border-accent/50",
        },
      }}
    />
  );
}
