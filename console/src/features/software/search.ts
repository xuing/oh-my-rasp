import { z } from "zod";
import type { ListBaselineFindingsData, ListDependenciesData } from "@/api/gen/types.gen";
import { zBaselineSeverity, zBaselineStatus, zVulnerabilitySeverity } from "@/api/gen/zod.gen";

const text = z.string().max(200).optional().catch(undefined);

/** Both views keep their filters in the URL; switching views starts the other one unfiltered. */
export const softwareSearch = z.object({
  view: z.enum(["dependencies", "baseline"]).optional().catch(undefined),
  q: text,
  ecosystem: text,
  risk: z.enum(["vulnerable", "exploited"]).optional().catch(undefined),
  min_severity: zVulnerabilitySeverity.optional().catch(undefined),
  severity: zBaselineSeverity.optional().catch(undefined),
  status: zBaselineStatus.optional().catch(undefined),
  offset: z.number().int().min(0).optional().catch(undefined),
  dependency: z.string().optional().catch(undefined),
  finding: z.string().optional().catch(undefined),
});

export type SoftwareSearch = z.infer<typeof softwareSearch>;
type Scope = { application_id: string; environment_id: string | undefined };

export function dependencyFilters(search: SoftwareSearch, scope: Scope): NonNullable<ListDependenciesData["query"]> {
  return {
    ...scope,
    q: search.q?.trim() || undefined,
    ecosystem: search.ecosystem || undefined,
    min_severity: search.min_severity,
    vulnerable: search.risk === "vulnerable" || undefined,
    known_exploited: search.risk === "exploited" || undefined,
  };
}

export function findingFilters(search: SoftwareSearch, scope: Scope): NonNullable<ListBaselineFindingsData["query"]> {
  return { ...scope, q: search.q?.trim() || undefined, severity: search.severity, status: search.status };
}

export const hasDependencyFilters = (search: SoftwareSearch) => Boolean(search.q?.trim() || search.ecosystem || search.risk || search.min_severity);
export const hasFindingFilters = (search: SoftwareSearch) => Boolean(search.q?.trim() || search.severity || search.status);
export const clearedFilters = {
  q: undefined,
  ecosystem: undefined,
  risk: undefined,
  min_severity: undefined,
  severity: undefined,
  status: undefined,
  offset: undefined,
} as const;
