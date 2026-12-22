import { z } from "zod";
import type { ListBaselineChecksData, ListDependenciesData } from "@/api/gen/types.gen";
import { zListBaselineChecksQuery, zListDependenciesQuery } from "@/api/gen/zod.gen";

const dependencies = zListDependenciesQuery.shape;
const checks = zListBaselineChecksQuery.shape;

/** Both views keep their filters in the URL; switching views starts the other one unfiltered. */
export const softwareSearch = z.object({
  view: z.enum(["dependencies", "baseline"]).optional().catch(undefined),
  // q feeds whichever view is shown, so it keeps to both views' rule.
  q: dependencies.q.and(checks.q).catch(undefined),
  ecosystem: dependencies.ecosystem.catch(undefined),
  risk: z.enum(["vulnerable", "exploited"]).optional().catch(undefined),
  min_severity: dependencies.min_severity.catch(undefined),
  severity: checks.severity.catch(undefined),
  status: checks.status.catch(undefined),
  offset: z.number().int().min(0).optional().catch(undefined),
  dependency: z.string().optional().catch(undefined),
  check: z.string().optional().catch(undefined),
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

/** What the baseline view shows: these select its checks, and the findings a check opens to, so its counts match them. */
export function checkFilters(search: SoftwareSearch, scope: Scope): NonNullable<ListBaselineChecksData["query"]> {
  return { ...scope, q: search.q?.trim() || undefined, severity: search.severity, status: search.status };
}

export const hasDependencyFilters = (search: SoftwareSearch) => Boolean(search.q?.trim() || search.ecosystem || search.risk || search.min_severity);
export const hasCheckFilters = (search: SoftwareSearch) => Boolean(search.q?.trim() || search.severity || search.status);
export const clearedFilters = {
  q: undefined,
  ecosystem: undefined,
  risk: undefined,
  min_severity: undefined,
  severity: undefined,
  status: undefined,
  offset: undefined,
} as const;
