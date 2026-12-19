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

/** The request for a choice. Classes go in a fixed order, so the same choice always makes the same request. */
export function cleanupRequest(choice: CleanupChoice, dryRun: boolean): CleanupRequest {
  return {
    before: new Date(`${choice.before}T00:00:00`).toISOString(),
    scope: choice.scope,
    application_id: choice.scope === "application" ? choice.applicationId : undefined,
    classes: cleanupClasses.filter((name) => choice.classes.includes(name)),
    dry_run: dryRun,
    confirmation: dryRun ? undefined : confirmationPhrase,
  };
}

/** Deleting is offered only for exactly the request that was previewed: the key is that request. */
export const previewKey = (choice: CleanupChoice) => JSON.stringify(cleanupRequest(choice, true));

export const complete = (choice: CleanupChoice) =>
  choice.before !== "" && choice.classes.length > 0 && (choice.scope === "organization" || Boolean(choice.applicationId));

export const totalRows = (counts: CleanupCounts) =>
  counts.events + counts.dependencies + counts.baseline_findings + counts.alert_deliveries + counts.cascaded_alert_deliveries;

/** A date input's value for a day `days` before `from`, in the reader's time zone. */
export function daysBefore(from: Date, days: number) {
  const day = new Date(from.getFullYear(), from.getMonth(), from.getDate() - days);
  return `${day.getFullYear()}-${String(day.getMonth() + 1).padStart(2, "0")}-${String(day.getDate()).padStart(2, "0")}`;
}
