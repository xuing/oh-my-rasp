import { useMutation, type UseMutationOptions } from "@tanstack/react-query";
import { useCallback, useRef, useState } from "react";
import { useI18n } from "@/i18n";
import { forGeneration, settleForGeneration, usePerson } from "@/lib/session";
import { toast } from "@/ui/toaster";
import { errorMessage } from "./errors";

/** Where a refused action says why: in the form or dialog that started it, or in a toast for a one-click action. */
export type ErrorPresentation = "inline" | "toast";

/**
 * useMutation behind one guard. `runAsync` starts the write unless one is in flight, and then returns that one's
 * promise; `run` does the same and swallows the outcome, which the mutation's state and callbacks carry. The guard is a
 * ref, so a second Enter or click in the same tick cannot slip past the re-render that disables the button, and it is
 * released when the request settles, even if the dialog that started it closed and reset the mutation meanwhile.
 * useMutation's own mutate and mutateAsync are not returned, so nothing goes around the guard.
 *
 * `isPending` is true from the click that starts the write, in the same render as anything else that click changed:
 * useMutation reports it a tick later, and a guard reading it in between would let the person leave a write in flight.
 *
 * A write belongs to the person who started it. If someone else is signed in by the time it settles, neither its
 * callbacks nor the promise `runAsync` returned act on it.
 */
export function useAction<TData, TError, TVariables, TContext = unknown>(
  options: UseMutationOptions<TData, TError, TVariables, TContext>,
  errors: ErrorPresentation,
) {
  const { t } = useI18n();
  const { generation } = usePerson();
  const mutation = useMutation<TData, TError, TVariables, TContext>({
    ...options,
    onSuccess: forGeneration(generation, options.onSuccess),
    onError: forGeneration(generation, (...args: Parameters<NonNullable<typeof options.onError>>) => {
      if (errors === "toast") toast.error(errorMessage(args[0], t));
      return options.onError?.(...args);
    }),
    onSettled: forGeneration(generation, options.onSettled),
  });
  const inFlight = useRef<Promise<TData> | null>(null);
  const [started, setStarted] = useState(false);
  const { mutate: _mutate, mutateAsync, ...state } = mutation;
  const runAsync = useCallback(
    (variables: TVariables): Promise<TData> => {
      if (inFlight.current) return settleForGeneration(generation, inFlight.current);
      setStarted(true);
      const write = mutateAsync(variables).finally(() => {
        inFlight.current = null;
        setStarted(false);
      });
      inFlight.current = write;
      return settleForGeneration(generation, write);
    },
    [mutateAsync, generation],
  );
  const run = useCallback((variables: TVariables) => void runAsync(variables).catch(() => undefined), [runAsync]);
  return { ...state, isPending: state.isPending || started, run, runAsync };
}
