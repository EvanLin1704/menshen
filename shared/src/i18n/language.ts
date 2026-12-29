import { z } from "zod";
import { languages } from "./languages";
import type { Language } from "./languages";

export const LanguageSchema = z.enum(languages);
export type Texts = readonly [zh: string, en: string, ja: string];
export const choose = ([zh, en, ja]: Texts, lang: Language): string => lang === "zh-TW" ? zh : lang === "ja" ? ja : en;
export const say = (lang: Language, zh: string, en: string, ja: string): string => choose([zh, en, ja], lang);
