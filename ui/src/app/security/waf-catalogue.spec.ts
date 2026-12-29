import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { WafCategoryKeySchema } from '@npc/shared';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { I18nService, translate } from '../core/i18n/i18n';
import { catalogueFixture, securityFetch } from './testing';
import { SecurityWafCatalogueComponent } from './waf-catalogue';
import { activeRules, wafCategories } from './waf-categories';

afterEach(() => { localStorage.removeItem('npc.language'); vi.unstubAllGlobals(); vi.restoreAllMocks(); });
async function render(catalogue: unknown = catalogueFixture, role: 'admin' | 'viewer' = 'viewer') {
  const mock = securityFetch(path => path === '/security/waf/catalogue' ? Response.json(catalogue) : undefined);
  await TestBed.configureTestingModule({ imports: [SecurityWafCatalogueComponent], providers: [provideRouter([])] }).compileComponents();
  TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
  const fixture = TestBed.createComponent(SecurityWafCatalogueComponent); await fixture.whenStable(); fixture.detectChanges();
  return { fixture, mock, root: fixture.nativeElement as HTMLElement };
}
const row = (root: HTMLElement, key: string) => root.querySelector<HTMLTableRowElement>(`tr[data-category="${key}"]`)!;

describe('WAF category metadata', () => {
  it('names every shared category key once, with a Chinese name and explanation', () => {
    expect(wafCategories.map(item => item.key)).toEqual(WafCategoryKeySchema.options);
    for (const item of wafCategories) {
      expect(translate(item.name, 'zh-TW', {}, false), item.key).toMatch(/\p{Script=Han}/u);
      expect(translate(item.summary, 'zh-TW', {}, false), item.key).toMatch(/\p{Script=Han}/u);
    }
  });
  it('counts the rules of levels 1 through N, never more than four levels', () => {
    const rules = { pl1: 19, pl2: 32, pl3: 7, pl4: 2 };
    expect([0, 1, 2, 3, 4, 9].map(level => activeRules(rules, level))).toEqual([0, 19, 51, 58, 60, 60]);
  });
});

describe('Security → WAF protection (zh-TW default)', () => {
  it('explains the three layers and lists the 14 categories in plain Chinese with per-level and active counts', async () => {
    const { root, mock } = await render();
    expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
    expect(root.textContent).toContain('WAF 如何保護你的網站'); expect(root.textContent).toContain('已知漏洞的虛擬修補');
    expect(root.querySelectorAll('table.categories tbody tr')).toHaveLength(14);
    const sqli = row(root, 'sqli');
    expect(sqli.querySelector('td.what strong')?.textContent).toBe('SQL 注入');
    expect(sqli.querySelector('td.what span')?.textContent).toBe('竄改資料庫查詢以竊取或破壞資料。');
    expect([...sqli.querySelectorAll('.pill')].map(pill => pill.classList.contains('on'))).toEqual([true, true, false, false]);
    expect(sqli.querySelector('.pill:nth-child(3)')?.getAttribute('title')).toBe('第 3 級：7 條規則');
    expect(sqli.querySelector('td.active')?.textContent?.trim()).toBe('51');
    expect(row(root, 'xss').querySelector('td.hits')?.textContent?.trim()).toBe('4');
    expect(row(root, 'method').classList.contains('idle')).toBe(true);
    expect([...root.querySelectorAll('.stat .value')].map(item => item.textContent?.trim())).toEqual(['第 2 級', '84', '30', '4.0.0-rc1']);
    expect(root.querySelector('a[href="/security/waf"]')?.textContent).toContain('調整全域等級');
    expect(root.querySelector('a[href="/hosts/proxy"]')).not.toBeNull();
  });
  it('lists virtual patches most-hit first, 25 per page, searchable by CVE or text, as escaped text', async () => {
    const { fixture, root } = await render();
    const rows = () => [...root.querySelectorAll('#virtual-patches tbody tr')];
    expect(rows()).toHaveLength(25);
    expect(rows()[0]?.querySelector('.chip')?.textContent).toBe('CVE-2021-44228');
    expect(rows()[0]?.querySelector('td.what')?.textContent).toBe('Log4Shell <script>x</script>'); expect(root.querySelector('script')).toBeNull();
    expect(rows()[0]?.querySelector('td.hits')?.textContent?.trim()).toBe('2');
    expect(root.querySelector('app-pagination')).not.toBeNull();
    const search = root.querySelector<HTMLInputElement>('#patch-filter')!;
    search.value = 'cve-2020-1003'; search.dispatchEvent(new Event('input')); fixture.detectChanges();
    expect(rows().map(item => item.querySelector('.chip')?.textContent)).toEqual(['CVE-2020-1003']);
    search.value = 'screenconnect'; search.dispatchEvent(new Event('input')); fixture.detectChanges();
    expect(rows()[0]?.querySelector('code.rule')?.textContent).toBe('vpatch-connectwise-auth-bypass');
    search.value = 'nothing like this'; search.dispatchEvent(new Event('input')); fixture.detectChanges();
    expect(root.textContent).toContain('沒有符合搜尋的虛擬修補。'); expect(root.querySelector('app-pagination')).toBeNull();
    expect(root.textContent).toContain('generic-wordpress-uploads-php');
  });
  it('marks capped hit counts as lower bounds', async () => {
    const { root } = await render({ ...catalogueFixture, hitsTruncated: true });
    expect(root.textContent).toContain('過去 24 小時的告警超過 500 筆');
    expect(row(root, 'xss').querySelector('td.hits')?.textContent?.trim()).toBe('≥ 4');
    expect(row(root, 'sqli').querySelector('td.hits')?.textContent?.trim()).toBe('0');
  });
  it('shows a missing CRS install and a failed load with a retry button', async () => {
    const { root } = await render({ ...catalogueFixture, crsVersion: null });
    expect([...root.querySelectorAll('.stat .value')].at(-1)?.textContent?.trim()).toBe('尚未安裝');
    TestBed.resetTestingModule();
    const failed = await render({ code: 'internal', message: 'Catalogue unavailable' });
    expect(failed.root.querySelector('.callout.danger button')?.textContent).toBe('重試');
  });
  it('switches the page to English without reloading', async () => {
    const { fixture, root } = await render();
    TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable(); fixture.detectChanges();
    expect(row(root, 'sqli').querySelector('td.what strong')?.textContent).toBe('SQL injection');
    expect(row(root, 'lfi').querySelector('td.what span')?.textContent).toBe('Path traversal with ../ to read server files such as /etc/passwd.');
    expect(root.querySelector('.stat .value')?.textContent?.trim()).toBe('Level 2');
  });
});

beforeEach(() => localStorage.removeItem('npc.language'));
