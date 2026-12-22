import type { AttackTrendPoint } from "@/api/gen/types.gen";

/**
 * Hours joined into days of the reader's calendar. The server counts in UTC and does not know where the reader is, so
 * its own days would start at nine in the morning in Tokyo; hours fall on the reader's days as they are.
 */
export function byDay(hours: readonly AttackTrendPoint[]): AttackTrendPoint[] {
  const days = new Map<string, AttackTrendPoint>();
  for (const hour of hours) {
    const key = new Date(hour.bucket_start).toDateString();
    const day = days.get(key);
    days.set(key, day ? { ...day, total: day.total + hour.total, blocked: day.blocked + hour.blocked, logged: day.logged + hour.logged } : hour);
  }
  return [...days.values()];
}
