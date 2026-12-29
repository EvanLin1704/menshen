import { Component, inject } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { I18nService, TranslatePipe, formatDate, message, translate } from './i18n';
import { apiErrorMessage } from './messages';

@Component({ template: `{{ 'Dashboard' | t: i18n.language() }}`, imports: [TranslatePipe] })
class PreferenceHost { readonly i18n = inject(I18nService); }

afterEach(() => { localStorage.clear(); vi.restoreAllMocks(); vi.unstubAllGlobals(); document.head.querySelector('meta[name="npc-language"]')?.remove(); document.documentElement.lang = 'en'; });
function serve(language: string): void {
  const meta = document.createElement('meta'); meta.name = 'npc-language'; meta.content = language; document.head.append(meta);
}
describe('browser language preference', () => {
  it('defaults to zh-TW and updates a pure pipe and html lang without reloading', async () => {
    const fixture = TestBed.createComponent(PreferenceHost); await fixture.whenStable();
    const service = TestBed.inject(I18nService);
    expect(service.language()).toBe('zh-TW'); expect(service.locale()).toBe('zh-Hant-TW');
    expect((fixture.nativeElement as HTMLElement).textContent).toBe('儀表板'); expect(document.documentElement.lang).toBe('zh-Hant-TW');
    service.setLanguage('en'); await fixture.whenStable();
    expect((fixture.nativeElement as HTMLElement).textContent).toBe('Dashboard'); expect(document.documentElement.lang).toBe('en');
    expect(localStorage.getItem('npc.language')).toBe('en');
  });
  it('starts in the language the server wrote into the page, unless this browser has its own choice', () => {
    serve('ja'); expect(TestBed.inject(I18nService).language()).toBe('ja'); expect(TestBed.inject(I18nService).t('Dashboard')).toBe('ダッシュボード');
    expect(localStorage.getItem('npc.language')).toBeNull();
    TestBed.resetTestingModule(); localStorage.setItem('npc.language', 'en'); expect(TestBed.inject(I18nService).language()).toBe('en');
    TestBed.resetTestingModule(); localStorage.clear(); document.head.querySelector('meta[name="npc-language"]')?.setAttribute('content', 'fr');
    expect(TestBed.inject(I18nService).language()).toBe('zh-TW');
  });
  it.each([[['ja-JP', 'en'], 'ja'], [['zh-CN', 'en'], 'zh-TW'], [['de-DE', 'en-GB', 'ja'], 'en'], [['fr'], 'en'], [[], 'en']] as const)('follows the browser languages %j on a new installation', (tags, expected) => {
    vi.spyOn(navigator, 'languages', 'get').mockReturnValue(tags);
    const service = TestBed.inject(I18nService); service.applyBrowserLanguage(); expect(service.language()).toBe(expected);
    expect(localStorage.getItem('npc.language')).toBeNull();
    service.setLanguage('zh-TW'); service.applyBrowserLanguage(); expect(service.language()).toBe('zh-TW');
  });
  it('reads English and ignores invalid stored preferences', () => {
    localStorage.setItem('npc.language', 'en'); expect(TestBed.inject(I18nService).language()).toBe('en');
    TestBed.resetTestingModule(); localStorage.setItem('npc.language', 'fr'); expect(TestBed.inject(I18nService).language()).toBe('zh-TW');
  });
  it('still switches when reads and writes are denied', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new DOMException('Denied'); });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new DOMException('Denied'); });
    const service = TestBed.inject(I18nService); expect(service.language()).toBe('zh-TW');
    expect(() => service.setLanguage('en')).not.toThrow(); expect(service.t('Dashboard')).toBe('Dashboard');
    service.applyServerLanguage('zh-TW'); expect(service.language()).toBe('en');
  });
  it('uses server defaults for invalid stored choices and never persists automatic defaults', () => {
    localStorage.setItem('npc.language', 'fr'); const service = TestBed.inject(I18nService);
    service.applyServerLanguage('en'); expect(service.language()).toBe('en');
    expect(localStorage.getItem('npc.language')).toBe('fr');
    service.applyServerLanguage('zh-TW'); expect(service.language()).toBe('zh-TW');
  });
  it('interpolates named parameters safely and retains source for existing messages', () => {
    const service = TestBed.inject(I18nService), notice = message('Delete {name}?', { name: '<b>$&{other}</b>' });
    expect(service.t(notice)).toBe('要刪除 <b>$&{other}</b> 嗎？');
    service.setLanguage('en'); expect(service.t(notice)).toBe('Delete <b>$&{other}</b>?');
    expect(service.t('Delete {name}?')).toBe('Delete {name}?');
  });
  it('keeps unknown English and reports each missing key only in development', () => {
    const warn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    expect(translate('Unknown test key 1', 'zh-TW', {}, true)).toBe('Unknown test key 1');
    translate('Unknown test key 1', 'zh-TW', {}, true); expect(warn).toHaveBeenCalledTimes(1);
    translate('Unknown production key', 'zh-TW', {}, false); expect(warn).toHaveBeenCalledTimes(1);
    translate('Unknown English key', 'en', {}, true); expect(warn).toHaveBeenCalledTimes(2);
  });
  it('translates known API and source failures and preserves unknown diagnostics', () => {
    const service = TestBed.inject(I18nService);
    expect(service.t(apiErrorMessage('forbidden', 'forbidden'))).toBe('沒有權限執行此操作');
    expect(service.t('Backup file is invalid or the passphrase is wrong')).toBe('備份檔案無效或備份密語錯誤');
    expect(service.t('HTTP 401 from the source')).toBe('來源傳回 HTTP 401');
    expect(service.t('GitHub API rate limit exhausted (store a token under Updates → Policy)')).toContain('更新 → 原則');
    expect(service.t('Network or DNS failure')).toBe('網路或 DNS 發生錯誤');
    expect(service.t('Too small: expected string to have >=12 characters')).toBe('請至少提供 12 個字元。');
    expect(service.t('Too big: expected number to be <=4')).toBe('請輸入小於或等於 4 的值。');
    expect(service.t('Invalid option: expected one of "a"|"b"')).toBe('請選擇有效的選項。');
    expect(service.t('Deleted host (proxy:1)')).toBe('已刪除的主機（proxy:1）');
    service.setLanguage('en'); expect(service.t('Too big: expected number to be <=4')).toBe('Use a value of at most 4.');
    expect(service.t('HTTP 401 from the source')).toBe('HTTP 401 from the source'); expect(service.t('hub data updated.')).toBe('hub data updated.');
    service.setLanguage('ja'); expect(service.t('HTTP 401 from the source')).toMatch(/HTTP 401.*[ぁ-ん]/);
    expect(translate(apiErrorMessage('internal', 'Upstream diagnostic xyz'), 'zh-TW', {}, false)).toBe('Upstream diagnostic xyz');
  });
  it('uses Intl for dates, numbers and relative time with a 24-hour zh-TW clock', () => {
    const service = TestBed.inject(I18nService), stamp = new Date(2026, 10, 2, 15, 4, 5);
    expect(service.date(stamp)).toContain('15:04:05'); expect(service.date(stamp)).not.toMatch(/AM|PM|上午|下午/);
    expect(service.number(12345.6)).toBe(new Intl.NumberFormat('zh-Hant-TW').format(12345.6));
    expect(service.relative(Date.now() - 120000)).toBe('2 分鐘前');
    service.setLanguage('en'); expect(service.relative(Date.now() - 120000)).toBe('2 minutes ago');
    service.setLanguage('ja'); expect(service.relative(Date.now() - 120000)).toBe('2 分前'); expect(service.date(stamp)).toContain('15:04:05');
    expect(service.locale()).toBe('ja'); expect(service.list(['a', 'b'])).toBe('a、b');
    expect(formatDate(null, 'zh-TW')).toBeNull(); expect(formatDate('invalid', 'zh-TW')).toBe('invalid');
  });
});
