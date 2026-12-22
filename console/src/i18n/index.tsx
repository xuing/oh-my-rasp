import { createContext, use, useCallback, useEffect, useMemo, useState, type ReactNode } from "react";
import { readStored, writeStored } from "@/lib/storage";
import type { Catalog } from "./catalog";
import { en } from "./en";
import { ja } from "./ja";
import { zh } from "./zh";
import * as f from "./format";
import { isLocale, type Locale } from "./locale";

export { isLocale, locales, localeNames, type Locale } from "./locale";

const catalogs: Record<Locale, Catalog> = { en, zh, ja };
const storageKey = "ohmyrasp.lang";

function initialLocale(): Locale {
  const stored = readStored(storageKey);
  if (isLocale(stored)) return stored;
  const preferred = navigator.languages.map((tag) => tag.slice(0, 2).toLowerCase()).find(isLocale);
  return preferred ?? "en";
}

type Time = string | Date;
const toDate = (value: Time) => (typeof value === "string" ? new Date(value) : value);

function formatters(locale: Locale) {
  return {
    number: (value: number, options?: Intl.NumberFormatOptions) => f.formatNumber(locale, value, options),
    compact: (value: number) => f.formatCompact(locale, value),
    percent: (fraction: number, digits?: number) => f.formatPercent(locale, fraction, digits),
    duration: (micros: number) => f.formatDuration(locale, micros),
    bytes: (bytes: number) => f.formatBytes(locale, bytes),
    dateTime: (value: Time) => f.formatDateTime(locale, toDate(value)),
    dateTimeFull: (value: Time) => f.formatDateTimeFull(locale, toDate(value)),
    moment: (value: Time, now: Date = new Date()) => f.formatMoment(locale, toDate(value), now),
    dateTimeExact: (value: Time) => f.formatDateTimeExact(locale, toDate(value)),
    day: (value: Time) => f.formatDay(locale, toDate(value)),
    date: (value: Time) => f.formatDate(locale, toDate(value)),
    time: (value: Time) => f.formatTime(locale, toDate(value)),
    relative: (value: Time, now: Date = new Date()) => f.formatRelative(locale, toDate(value), now),
  };
}

export type Formatters = ReturnType<typeof formatters>;

type I18n = {
  locale: Locale;
  setLocale: (locale: Locale) => void;
  t: Catalog;
  fmt: Formatters;
};

const I18nContext = createContext<I18n | null>(null);

export function I18nProvider({ children }: { children: ReactNode }) {
  const [locale, setLocaleState] = useState<Locale>(initialLocale);

  useEffect(() => {
    document.documentElement.lang = f.localeTag(locale);
  }, [locale]);

  const setLocale = useCallback((next: Locale) => {
    writeStored(storageKey, next);
    setLocaleState(next);
  }, []);

  const value = useMemo<I18n>(() => ({ locale, setLocale, t: catalogs[locale], fmt: formatters(locale) }), [locale, setLocale]);
  return <I18nContext value={value}>{children}</I18nContext>;
}

export function useI18n(): I18n {
  const value = use(I18nContext);
  if (!value) throw new Error("useI18n must be used inside <I18nProvider>");
  return value;
}
