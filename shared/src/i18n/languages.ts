export const languages = ["zh-TW", "en", "ja"] as const;
export type Language = typeof languages[number];
export const languageNames = { "zh-TW": "繁體中文", en: "English", ja: "日本語" } as const satisfies Record<Language, string>;
export const languageTags = { "zh-TW": "zh-Hant-TW", en: "en", ja: "ja" } as const satisfies Record<Language, string>;
export const languageTag = (language: Language): string => language === "zh-TW" ? languageTags["zh-TW"] : language === "ja" ? languageTags.ja : languageTags.en;
export const parseLanguage = (value: unknown): Language | null => languages.find((language) => language === value) ?? null;
export function matchLanguage(tags: readonly string[]): Language | null {
  for (const tag of tags) {
    const primary = tag.toLowerCase().split("-")[0];
    if (primary === "zh") return "zh-TW";
    if (primary === "en" || primary === "ja") return primary;
  }
  return null;
}
