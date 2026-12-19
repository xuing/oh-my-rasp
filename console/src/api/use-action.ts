import { useMutation, type UseMutationOptions } from "@tanstack/react-query";
import { useCallback, useRef } from "react";
import { useI18n } from "@/i18n";
import { toast } from "@/ui/toaster";
import { errorMessage } from "./errors";

/** Where a refused action says why: in the form or dialog that started it, or in a toast for a one-click action. */
export type ErrorPresentation = "inline" | "toast";

/**
 * useMutation plus `run`, which ignores calls while one is in flight. The guard is a ref, so a second Enter or
 * click in the same tick cannot slip past the re-render that disables the button. It is released when the
 * request settles, even if the dialog that started it closed and reset the mutation meanwhile.
 */
export function useAction<TData, TError, TVariables, TContext = unknown>(
  options: UseMutationOptions<TData, TError, TVariables, TContext>,
  errors: ErrorPresentation,
) {
  const { t } = useI18n();
  const mutation = useMutation<TData, TError, TVariables, TContext>({
    ...options,
    onError: (...args) => {
      if (errors === "toast") toast.error(errorMessage(args[0], t));
      return options.onError?.(...args);
    },
  });
  const inFlight = useRef(false);
  const { mutateAsync } = mutation;
  const run = useCallback(
    (variables: TVariables) => {
      if (inFlight.current) return;
      inFlight.current = true;
      void mutateAsync(variables)
        .catch(() => undefined)
        .finally(() => {
          inFlight.current = false;
        });
    },
    [mutateAsync],
  );
  return { ...mutation, run };
}
