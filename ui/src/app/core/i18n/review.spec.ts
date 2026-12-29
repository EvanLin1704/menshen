import { TestBed } from '@angular/core/testing';
import { TitleStrategy, provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { eventFixture, p3Fetch, renderP3 } from '../../updates/testing';
import { pageOf } from '../../hosts/testing';
import { ChannelEditorComponent } from '../../notifications/channel-editor';
import { NotificationLogsComponent } from '../../notifications/logs';
import { notificationsRoutes } from '../../notifications/notifications.routes';
import { SecuritySettingsComponent } from '../../security/settings';
import { securityFetch } from '../../security/testing';
import { I18nService } from './i18n';
import { MessageCatalog } from './catalog';
import { sourceMessage } from './source-messages';
import { TranslatedTitleStrategy } from './title';

beforeEach(() => localStorage.clear());
afterEach(() => { localStorage.clear(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it.each([
  ['geoip 2026-11 available', 'geoip 2026-11 新版本可用'],
  ['This image ships 2026-10. https://example.test/release', '此映像內含版本 2026-10。https://example.test/release'],
  ['github.nginx recovered', '來源 github.nginx 已恢復'],
  ['github.nginx failed three checks', '來源 github.nginx 已連續三次檢查失敗'],
  ['nginx restarted', 'nginx 已重新啟動'],
  ['crowdsec restarted (crash loop)', 'crowdsec 持續異常，反覆重新啟動'],
  ['nginx restarted after exit 1; 3 total restarts.', 'nginx 在結束代碼 1 後重新啟動；累計重新啟動 3 次。'],
  ['Certificate renewal failed: example.test', '憑證續期失敗：example.test'],
  ['Certificate expiring: example.test', '憑證即將到期：example.test'],
  ['Certificate expires in 2 days.', '憑證將於 2 天後到期。'],
  ['Failed login burst for admin@example.test from 192.0.2.1.', 'admin@example.test 從 192.0.2.1 短時間內多次登入失敗。'],
  ['admin@example.test signed in from 192.0.2.1, unseen for this user in 30 days.', 'admin@example.test 從過去 30 天未使用過的位址 192.0.2.1 登入。'],
  ['admin@example.test disabled TOTP.', 'admin@example.test 已停用兩步驟驗證。'],
  ['Automatic hub update applied', '自動更新 規則庫：已套用'],
  ['hub data updated to edition 2026-11.', '規則庫 資料已更新至版本 2026-11。'],
  ['hub data updated.', '規則庫 資料已更新。'],
  ['3 new decisions. Blocks per host: example.test: 2. Top banned sources: none.', '封鎖黑名單新增 3 筆。各主機攔截數：example.test: 2。主要封鎖來源：無。'],
])('translates historical event title/body formats in Chinese and preserves English: %s', (source, zh) => {
  const catalog = TestBed.inject(MessageCatalog), i18n = TestBed.inject(I18nService);
  const event = { ...eventFixture, data: {}, title: source, body: source };
  expect(sourceMessage(source)).not.toBeNull();
  expect(catalog.event(event)).toEqual({ title: zh, body: zh });
  i18n.setLanguage('en'); expect(catalog.event(event)).toEqual({ title: source, body: source });
});

it('uses fallback identity so structured catalog prose stays first even when it equals the stored text', () => {
  const catalog = TestBed.inject(MessageCatalog);
  const event = { ...eventFixture, title: 'nginx 安全公告：CVE-2026-1234', body: 'geoip 2026-11 available',
    data: { component: 'nginx', id: 'CVE-2026-1234', summary: 'geoip 2026-11 available' } };
  expect(catalog.event(event)).toEqual({ title: event.title, body: event.body });
  TestBed.inject(I18nService).setLanguage('en');
  expect(catalog.event(event)).toEqual({ title: 'CVE-2026-1234: nginx', body: event.body });
});

it('renders historical event formats and exact static messages, retaining unknown text and escaped parameters', async () => {
  const title = 'geoip 2026-11 available', body = 'This image ships 2026-10. https://example.test/release';
  const unknown = 'Unrecognized upstream prose <img src=x>.';
  expect(sourceMessage('prefix Certificate expires in 2 days. suffix')).toBeNull();
  p3Fetch(path => path.startsWith('/notifications/events?') ? Response.json(pageOf([
    { ...eventFixture, type: 'release_available', data: { component: 'geoip' }, title, body },
    { ...eventFixture, id: 4, data: {}, title: unknown, body: 'Certificate expiring: <b>{name}</b>' },
    { ...eventFixture, id: 5, data: {}, title: 'Daily WAF / IPS summary', body: 'Automatic update failed; previous data restored.' },
  ])) : undefined);
  const fixture = await renderP3(NotificationLogsComponent, 'events'), root = fixture.nativeElement as HTMLElement;
  expect(root.textContent).toContain('geoip 2026-11 新版本可用');
  expect(root.textContent).toContain('此映像內含版本 2026-10。https://example.test/release');
  expect(root.textContent).toContain(unknown); expect(root.textContent).toContain('憑證即將到期：<b>{name}</b>');
  expect(root.textContent).toContain('每日 WAF／IPS 摘要'); expect(root.textContent).toContain('自動更新失敗；已還原先前的資料。');
  expect(root.querySelector('img, b')).toBeNull();
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable();
  expect(root.textContent).toContain(title); expect(root.textContent).toContain(body); expect(root.textContent).toContain(unknown);
});

it('describes threshold suppression, eligible advisory digest routing and hub escalation in both languages', async () => {
  p3Fetch(); const fixture = await renderP3(ChannelEditorComponent), root = fixture.nativeElement as HTMLElement;
  expect(root.textContent).toContain('低於通知管道門檻的事件不會送達。');
  expect(root.textContent).toContain('符合門檻的安全公告若設為立即送達，但嚴重程度低於「高」，則會列入每日摘要。');
  expect(root.textContent).toContain('規則庫新增 CVE 修補規則時，可將每日摘要分送提升為立即送達。');
  expect(root.querySelector('th:last-child')?.textContent).toBe('送達方式');
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable();
  expect(root.textContent).toContain('Events below the channel threshold are not delivered.');
  expect(root.textContent).toContain('For events meeting the threshold, advisories routed to immediate delivery with severity below high enter the digest.');
  expect(root.textContent).toContain('New hub CVE patches can escalate a digest route to immediate delivery.');
  expect(root.querySelector('th:last-child')?.textContent).toBe('Delivery');
});

it('describes admin-host WAF block mode, relaxed rate limits and the direct listener in both languages', async () => {
  securityFetch(); const fixture = await renderP3(SecuritySettingsComponent, 'admin'), root = fixture.nativeElement as HTMLElement;
  expect(root.textContent).toContain('一律套用 WAF 阻擋模式與寬鬆速率限制預設組合。仍可直接連線至管理接聽端。');
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable();
  expect(root.textContent).toContain('WAF block mode and the relaxed rate-limit preset always apply. The direct admin listener remains available.');
});

it('labels the actual Delivery route tab and document title as a log in both languages', async () => {
  p3Fetch(); TestBed.configureTestingModule({ providers: [provideRouter([
    { path: 'notifications', children: notificationsRoutes },
  ]), { provide: TitleStrategy, useClass: TranslatedTitleStrategy }] });
  const harness = await RouterTestingHarness.create('/notifications/delivery'); await harness.fixture.whenStable();
  const tab = harness.routeNativeElement?.querySelector('a[href="/notifications/delivery"]');
  expect(tab?.textContent).toBe('送達紀錄'); expect(document.title).toBe('通知 · 送達紀錄 · Menshen');
  TestBed.inject(I18nService).setLanguage('en'); await harness.fixture.whenStable();
  expect(tab?.textContent).toBe('Delivery log'); expect(document.title).toBe('Notifications · Delivery log · Menshen');
});
