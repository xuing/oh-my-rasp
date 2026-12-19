// Locale-aware formatters. Pure functions of (locale, value), so they can be
// unit-tested and shared by every screen. Imports use explicit .ts extensions
// so `node --test` can load this module directly.
import type { Locale } from "./locale.ts";

const tags: Record<Locale, string> = { en: "en", zh: "zh-CN", ja: "ja-JP" };

export function localeTag(locale: Locale): string {
  return tags[locale];
}

export function formatNumber(locale: Locale, value: number, options?: Intl.NumberFormatOptions): string {
  return new Intl.NumberFormat(tags[locale], options).format(value);
}

export function formatCompact(locale: Locale, value: number): string {
  return new Intl.NumberFormat(tags[locale], { notation: "compact", maximumFractionDigits: 1 }).format(value);
}

export function formatPercent(locale: Locale, fraction: number, digits = 1): string {
  return new Intl.NumberFormat(tags[locale], { style: "percent", maximumFractionDigits: digits }).format(fraction);
}

/** Microseconds → "850 µs", "12.3 ms", "1.38 s": three significant figures, unit chosen by magnitude. */
export function formatDuration(locale: Locale, micros: number): string {
  const nf = (n: number) => new Intl.NumberFormat(tags[locale], { maximumSignificantDigits: 3 }).format(n);
  if (micros < 1_000) return `${nf(micros)} µs`;
  if (micros < 1_000_000) return `${nf(micros / 1_000)} ms`;
  return `${nf(micros / 1_000_000)} s`;
}

const byteUnits = ["byte", "kilobyte", "megabyte", "gigabyte", "terabyte"] as const;

/** Bytes → "31.8 MB" (binary steps, decimal-looking unit names as users expect). */
export function formatBytes(locale: Locale, bytes: number): string {
  if (bytes < 1024) return `${new Intl.NumberFormat(tags[locale]).format(bytes)} B`;
  let value = bytes;
  let unit = 0;
  while (value >= 1024 && unit < byteUnits.length - 1) {
    value /= 1024;
    unit += 1;
  }
  return new Intl.NumberFormat(tags[locale], {
    style: "unit",
    unit: byteUnits[unit],
    unitDisplay: "short",
    maximumFractionDigits: 1,
  }).format(value);
}

export function formatDateTime(locale: Locale, date: Date): string {
  return new Intl.DateTimeFormat(tags[locale], { dateStyle: "medium", timeStyle: "short" }).format(date);
}

export function formatDateTimeFull(locale: Locale, date: Date): string {
  return new Intl.DateTimeFormat(tags[locale], {
    dateStyle: "full",
    timeStyle: "long",
  }).format(date);
}

export function formatDate(locale: Locale, date: Date): string {
  return new Intl.DateTimeFormat(tags[locale], { dateStyle: "medium" }).format(date);
}

export function formatTime(locale: Locale, date: Date): string {
  return new Intl.DateTimeFormat(tags[locale], { timeStyle: "short" }).format(date);
}

const relativeSteps: [Intl.RelativeTimeFormatUnit, number][] = [
  ["second", 60],
  ["minute", 60],
  ["hour", 24],
  ["day", 30],
  ["month", 12],
  ["year", Number.POSITIVE_INFINITY],
];

/** "3 minutes ago", "in 2 hours", "just now" under 10 seconds. */
export function formatRelative(locale: Locale, date: Date, now: Date): string {
  const rtf = new Intl.RelativeTimeFormat(tags[locale], { numeric: "auto", style: "long" });
  let delta = (date.getTime() - now.getTime()) / 1000;
  if (Math.abs(delta) < 10) return rtf.format(0, "second");
  for (const [unit, size] of relativeSteps) {
    if (Math.abs(delta) < size) return rtf.format(Math.round(delta), unit);
    delta /= size;
  }
  return rtf.format(Math.round(delta), "year");
}
