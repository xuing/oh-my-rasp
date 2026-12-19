export const locales = ["en", "zh", "ja"] as const;
export type Locale = (typeof locales)[number];

export function isLocale(value: unknown): value is Locale {
  return typeof value === "string" && (locales as readonly string[]).includes(value);
}

/** Endonyms: each language is named in itself, so a user can always find their own. */
export const localeNames: Record<Locale, string> = { en: "English", zh: "简体中文", ja: "日本語" };
