import { Toaster as Sonner } from "sonner";
import { useTheme } from "@/lib/theme";

export { toast } from "sonner";

export function Toaster() {
  const { resolved } = useTheme();
  return (
    <Sonner
      theme={resolved}
      position="bottom-right"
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
