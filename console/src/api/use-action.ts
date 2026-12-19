import { useMutation, type UseMutationOptions } from "@tanstack/react-query";
import { useCallback, useRef } from "react";

/**
 * useMutation plus `run`, which ignores calls while one is in flight. The guard
 * is a ref, so a second Enter or click in the same tick cannot slip past the
 * re-render that disables the button.
 */
export function useAction<TData, TError, TVariables, TContext = unknown>(
  options: UseMutationOptions<TData, TError, TVariables, TContext>,
) {
  const mutation = useMutation(options);
  const inFlight = useRef(false);
  const { mutate } = mutation;
  const run = useCallback(
    (variables: TVariables) => {
      if (inFlight.current) return;
      inFlight.current = true;
      mutate(variables, { onSettled: () => void (inFlight.current = false) });
    },
    [mutate],
  );
  return { ...mutation, run };
}
