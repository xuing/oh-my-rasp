import type { CleanupClass, CleanupCounts, CleanupRequest } from "@/api/gen/types.gen";
import { zCleanupClass } from "@/api/gen/zod.gen";

export const cleanupClasses: readonly CleanupClass[] = zCleanupClass.options;
export const confirmationPhrase = "DELETE";

/** What the reader chose: a calendar day (local midnight is the cutoff), a scope, and the classes to delete. */
export type CleanupChoice = {
  before: string;
  scope: CleanupRequest["scope"];
  applicationId: string | undefined;
  classes: readonly CleanupClass[];
};

/**
 * The instant a calendar day ("YYYY-MM-DD") begins in the reader's time zone, or undefined when the text is not a real
 * day or the day has not begun yet (nothing recorded so far is older than a future day, so it would only mislead).
 */
export function cutoffInstant(day: string, now: Date): string | undefined {
  const match = /^(\d{4})-(\d{2})-(\d{2})$/.exec(day);
  if (!match) return undefined;
  const [year, month, date] = match.slice(1).map(Number) as [number, number, number];
  const midnight = new Date(0);
  midnight.setFullYear(year, month - 1, date);
  midnight.setHours(0, 0, 0, 0);
  if (midnight.getFullYear() !== year || midnight.getMonth() !== month - 1 || midnight.getDate() !== date || midnight > now) return undefined;
  return midnight.toISOString();
}

/**
 * The request for a choice, or undefined while the choice cannot make one (no real day up to today, no class, or no
 * application for an application scope). Classes go in a fixed order, so the same choice always makes the same request.
 */
export function cleanupRequest(choice: CleanupChoice, dryRun: boolean, now: Date): CleanupRequest | undefined {
  const before = cutoffInstant(choice.before, now);
  if (before === undefined || choice.classes.length === 0 || (choice.scope === "application" && !choice.applicationId)) return undefined;
  return {
    before,
    scope: choice.scope,
    application_id: choice.scope === "application" ? choice.applicationId : undefined,
    classes: cleanupClasses.filter((name) => choice.classes.includes(name)),
    dry_run: dryRun,
    confirmation: dryRun ? undefined : confirmationPhrase,
  };
}

/** Deleting is offered only for exactly the request that was previewed: the key is that request. */
export function previewKey(choice: CleanupChoice, now: Date): string | undefined {
  const request = cleanupRequest(choice, true, now);
  return request && JSON.stringify(request);
}

export const totalRows = (counts: CleanupCounts) =>
  counts.events + counts.rule_overhead + counts.dependencies + counts.baseline_findings + counts.alert_deliveries + counts.cascaded_alert_deliveries;

/** A date input's value for a day `days` before `from`, in the reader's time zone. */
export function daysBefore(from: Date, days: number) {
  const day = new Date(from.getFullYear(), from.getMonth(), from.getDate() - days);
  return `${day.getFullYear()}-${String(day.getMonth() + 1).padStart(2, "0")}-${String(day.getDate()).padStart(2, "0")}`;
}
