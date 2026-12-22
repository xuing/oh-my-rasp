import { useQuery } from "@tanstack/react-query";
import { listPolicyAlgorithmsOptions } from "@/api/gen/@tanstack/react-query.gen";
import type { Algorithm, PolicyAlgorithm } from "@/api/gen/types.gen";
import { useMe } from "@/api/me";

/** Every detection the agents have, by hook, with what each one catches in words. Empty until read, or without the right to. */
export function useAlgorithms(): readonly PolicyAlgorithm[] {
  const { may } = useMe();
  return useQuery({ ...listPolicyAlgorithmsOptions(), enabled: may("listPolicyAlgorithms") }).data?.items ?? [];
}

export const findAlgorithm = (hooks: readonly PolicyAlgorithm[], hook: string, id: string | undefined): Algorithm | undefined =>
  hooks.find((entry) => entry.hook === hook)?.algorithms.find((algorithm) => algorithm.id === id);
