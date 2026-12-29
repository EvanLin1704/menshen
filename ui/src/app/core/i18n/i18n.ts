import { DOCUMENT } from '@angular/common';
import { Injectable, Pipe, effect, inject, isDevMode, signal } from '@angular/core';
import type { PipeTransform } from '@angular/core';
import { languageTag, matchLanguage, parseLanguage } from '@npc/shared/languages';
import type { Language } from '@npc/shared/languages';
import { en } from './en';
import { ja } from './ja';
import { zhTW } from './zh-TW';
import { knownMessage } from './messages';

export type { Language } from '@npc/shared/languages';
export type TranslationKey = keyof typeof zhTW;
export type Parameters = Readonly<Record<string, string | number | Message | null | undefined>>;
export interface Message { readonly key: string; readonly params: Parameters; }
export type Translation = string | Message;

export function message(key: TranslationKey, params: Parameters = {}): Message { return { key, params }; }
const missing = new Set<string>();
const chinese: ReadonlyMap<string, string> = new Map(Object.entries(zhTW));
const japanese: ReadonlyMap<string, string> = new Map(Object.entries(ja));
const english: ReadonlyMap<string, string> = new Map(Object.entries(en));
const dictionaries: ReadonlyMap<Language, ReadonlyMap<string, string>> = new Map([['zh-TW', chinese], ['en', english], ['ja', japanese]]);
const translatedValues: ReadonlySet<string> = new Set([...chinese.values(), ...english.values(), ...japanese.values()]);
export function translate(value: Translation | null | undefined, language: Language, params: Parameters = {}, report = isDevMode()): string {
  if (value == null || value === '') return '';
  if (typeof value !== 'string') return translate(value.key, language, value.params, report);
  const translated = dictionaries.get(language)?.get(value);
  const known = chinese.has(value) ? null : knownMessage(value);
  if (known) return translate(known.key, language, known.params, report);
  if (!chinese.has(value) && report && !translatedValues.has(value) && /[A-Za-z]/.test(value) && !missing.has(value)) {
    missing.add(value); console.warn(`[i18n] Missing key: ${value}`);
  }
  return (translated ?? value).replace(/\{([A-Za-z][A-Za-z0-9_]*)\}/g, (token: string, name: string) => {
    const entry = Object.entries(params).find(([key]) => key === name);
    if (!entry) return token;
    const parameter = entry[1];
    return typeof parameter === 'object' && parameter !== null ? translate(parameter, language, {}, report) : String(parameter ?? '');
  });
}

@Injectable({ providedIn: 'root' })
export class I18nService {
  private readonly document = inject(DOCUMENT);
  private browserChoice = this.readPreference();
  private readonly preference = signal<Language>(this.browserChoice ?? this.pageLanguage());
  readonly language = this.preference.asReadonly();
  constructor() { effect(() => { this.document.documentElement.lang = this.locale(); }); }
  private readPreference(): Language | null {
    try {
      const stored = this.document.defaultView?.localStorage.getItem('npc.language');
      return parseLanguage(stored);
    } catch { return null; }
  }
  private pageLanguage(): Language {
    const served = this.document.querySelector<HTMLMetaElement>('meta[name="npc-language"]')?.content;
    return parseLanguage(served) ?? 'zh-TW';
  }
  setLanguage(language: Language): void {
    this.browserChoice = language;
    this.preference.set(language);
    try { this.document.defaultView?.localStorage.setItem('npc.language', language); } catch { }
  }
  applyServerLanguage(language: Language): void { this.preference.set(this.browserChoice ?? language); }
  applyBrowserLanguage(): void { this.applyServerLanguage(matchLanguage(this.document.defaultView?.navigator.languages ?? []) ?? 'en'); }
  locale(): string { return languageTag(this.language()); }
  list(items: readonly string[]): string { return items.join(this.language() === 'en' ? ', ' : '、'); }
  t(value: Translation | null | undefined, params: Parameters = {}): string { return translate(value, this.language(), params); }
  number(value: number | null | undefined, options?: Intl.NumberFormatOptions): string { return value == null ? '—' : new Intl.NumberFormat(this.locale(), options).format(value); }
  date(value: string | number | Date | null | undefined, options?: Intl.DateTimeFormatOptions): string | null {
    return formatDate(value, this.language(), options);
  }
  relative(value: string | number | Date, now = Date.now()): string {
    const seconds = (new Date(value).getTime() - now) / 1000;
    const [unit, scale]: [Intl.RelativeTimeFormatUnit, number] = Math.abs(seconds) < 60 ? ['second', 1] : Math.abs(seconds) < 3600 ? ['minute', 60] : Math.abs(seconds) < 86400 ? ['hour', 3600] : ['day', 86400];
    return new Intl.RelativeTimeFormat(this.locale(), { numeric: 'auto' }).format(Math.round(seconds / scale), unit);
  }
}
export function formatDate(value: string | number | Date | null | undefined, language: Language, options?: Intl.DateTimeFormatOptions): string | null {
  if (value == null || value === '') return null;
  const date = new Date(value);
  if (!Number.isFinite(date.getTime())) return String(value);
  return new Intl.DateTimeFormat(languageTag(language), {
    ...(options ?? { dateStyle: 'medium', timeStyle: 'medium' }), ...(language === 'en' ? {} : { hourCycle: 'h23' }),
  }).format(date);
}

@Pipe({ name: 't', standalone: true, pure: true })
export class TranslatePipe implements PipeTransform {
  transform(value: Translation | null | undefined, language: Language, params: Parameters = {}): string { return translate(value, language, params); }
}
@Pipe({ name: 'localDate', standalone: true, pure: true })
export class LocaleDatePipe implements PipeTransform {
  transform(value: string | number | Date | null | undefined, language: Language): string | null { return formatDate(value, language); }
}
