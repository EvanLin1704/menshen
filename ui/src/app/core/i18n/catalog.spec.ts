import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { auditActions, auditObjectTypes } from '@npc/shared';
import type { AuditEntry } from '@npc/shared';
import { ApiClient } from '../api/api-client';
import { SessionStore } from '../api/session.store';
import { sessionFixture } from '../api/test-fixtures';
import { mockFetch, pageOf, settingsFixture } from '../../hosts/testing';
import { NotificationLogsComponent } from '../../notifications/logs';
import { ChannelEditorComponent } from '../../notifications/channel-editor';
import { NotificationSettingsComponent } from '../../notifications/settings';
import { AuditComponent } from '../../pages/audit/audit';
import { SettingsComponent } from '../../pages/settings/settings';
import { LoginComponent } from '../../pages/login/login';
import { SetupComponent } from '../../pages/setup/setup';
import { UpdatesComponent } from '../../updates/updates';
import { UpdatesCardComponent } from '../../pages/dashboard/updates-card';
import { advisoryFixture, eventFixture, fetchPath, jsonBody, p3Fetch, renderP3 } from '../../updates/testing';
import { SecuritySettingsComponent } from '../../security/settings';
import { SecurityOperationsComponent } from '../../security/operations';
import { allowlistFixture, securityFetch } from '../../security/testing';
import { I18nService } from './i18n';

beforeEach(() => localStorage.clear());
afterEach(() => { localStorage.clear(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it('renders catalog event types, severities, titles and bodies in both languages, keeping historical text as fallback', async () => {
  p3Fetch(path => path.startsWith('/notifications/events?') ? Response.json(pageOf([
    { ...eventFixture, type: 'login_new_admin_ip', severity: 'critical', data: { email: 'admin@example.test', address: '192.0.2.1' } },
    { ...eventFixture, id: 4, title: 'Stored historical title <b>plain</b>', body: 'Stored historical body <img src=x>', data: {} },
  ])) : undefined);
  const fixture = await renderP3(NotificationLogsComponent, 'events'), root = fixture.nativeElement as HTMLElement;
  expect(root.querySelector('#event-type option[value=login_new_admin_ip]')?.textContent).toBe('管理員從新位址登入');
  expect(root.querySelector('tbody')?.textContent).toContain('管理員從新位址登入');
  expect(root.querySelector('app-badge')?.textContent).toBe('嚴重');
  expect(root.textContent).toContain('admin@example.test 從 192.0.2.1 登入；此使用者在過去 30 天未曾使用此位址。');
  expect(root.textContent).toContain('Stored historical title <b>plain</b>');
  expect(root.textContent).toContain('Stored historical body <img src=x>');
  expect(root.querySelector('img, b')).toBeNull();
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable();
  expect(root.querySelector('#event-type option[value=login_new_admin_ip]')?.textContent).toBe('New administrator address');
  expect(root.querySelector('tbody')?.textContent).toContain('New administrator address');
  expect(root.querySelector('app-badge')?.textContent).toBe('critical');
  expect(root.textContent).toContain('admin@example.test signed in from 192.0.2.1, unseen for this user in 30 days.');
});

it('renders catalog delivery statuses in the rows and filter options', async () => {
  p3Fetch(); const fixture = await renderP3(NotificationLogsComponent, 'delivery'), root = fixture.nativeElement as HTMLElement;
  expect(root.querySelector('app-badge')?.textContent).toBe('送達失敗');
  expect(root.querySelector('#outbox-status option[value=queued]')?.textContent).toBe('等待送達');
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable();
  expect(root.querySelector('app-badge')?.textContent).toBe('Failed');
  expect(root.querySelector('#outbox-status option[value=queued]')?.textContent).toBe('Queued');
});

it('renders catalog advisory severity/status labels and filters, preserving upstream prose', async () => {
  p3Fetch(path => path.startsWith('/updates/advisories?') ? Response.json(pageOf([{ ...advisoryFixture, severity: 'critical', status: 'not_affected' }])) : undefined);
  const fixture = await renderP3(UpdatesComponent, 'advisories'), root = fixture.nativeElement as HTMLElement;
  expect(root.querySelector('tbody')?.textContent).toContain('嚴重'); expect(root.querySelector('tbody')?.textContent).toContain('不受影響');
  expect(root.querySelector('#advisory-severity option[value=critical]')?.textContent).toBe('嚴重');
  expect(root.querySelector('#advisory-status option[value=open]')?.textContent).toBe('待處理');
  expect(root.textContent).toContain(advisoryFixture.summary); expect(root.querySelector('script')).toBeNull();
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable();
  expect(root.querySelector('tbody')?.textContent).toContain('critical'); expect(root.querySelector('tbody')?.textContent).toContain('Not affected');
  expect(root.querySelector('#advisory-status option[value=open]')?.textContent).toBe('Open');
});

it.each([UpdatesCardComponent, NotificationSettingsComponent, ChannelEditorComponent])('uses catalog severity wording on the dashboard and threshold selects (%s)', async component => {
  p3Fetch(); const fixture = await renderP3<unknown>(component), root = fixture.nativeElement as HTMLElement;
  if (fixture.componentInstance instanceof ChannelEditorComponent) fixture.componentInstance.editing.set(null);
  expect(root.textContent).toContain('嚴重'); expect(root.textContent).not.toContain('重大');
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable(); expect(root.textContent).toContain('critical');
});

it('renders catalog audit action/object labels and submits action/object selects as exact ids', async () => {
  const entry: AuditEntry = { id: 1, ts: '2026-11-02T00:00:00Z', actorType: 'user', actorId: 1, actorLabel: 'admin@example.test', action: 'auth.login', objectType: 'generation', objectId: 40, summary: 'Stored English summary', diff: { secret: 'redacted metadata', id: 40 }, ip: null, requestId: null };
  const fetchMock = mockFetch(path => path.startsWith('/audit?') ? Response.json(pageOf([entry, { ...entry, id: 2, action: 'future.action', objectType: 'future.object', objectId: null }])) : undefined);
  TestBed.configureTestingModule({ providers: [provideRouter([])] });
  const fixture = TestBed.createComponent(AuditComponent); await fixture.whenStable(); const root = fixture.nativeElement as HTMLElement;
  expect(root.querySelector('tbody')?.textContent).toContain('已登入: 40'); expect(root.querySelector('tbody')?.textContent).toContain('設定版本 40');
  expect(root.querySelector('tbody')?.textContent).toContain('future.action'); expect(root.querySelector('tbody')?.textContent).toContain('future.object');
  expect(root.textContent).not.toContain('redacted metadata');
  const action = root.querySelector<HTMLSelectElement>('#audit-action')!, object = root.querySelector<HTMLSelectElement>('#audit-objectType')!;
  expect(action.options.length).toBe(auditActions.length + 1); expect(object.options.length).toBe(auditObjectTypes.length + 1);
  expect(action.querySelector('option[value="auth.login"]')?.textContent).toBe('已登入');
  action.value = 'auth.login'; action.dispatchEvent(new Event('change')); object.value = 'generation'; object.dispatchEvent(new Event('change'));
  await fixture.componentInstance.filter();
  const url = new URL(fetchPath(fetchMock.mock.calls.at(-1)![0]), 'http://npc.test');
  expect(url.searchParams.get('action')).toBe('auth.login'); expect(url.searchParams.get('objectType')).toBe('generation');
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable();
  expect(root.querySelector('tbody')?.textContent).toContain('Signed in: 40'); expect(root.querySelector('tbody')?.textContent).toContain('Configuration generation 40');
  expect(action.querySelector('option[value="auth.login"]')?.textContent).toBe('Signed in');
  root.querySelector<HTMLButtonElement>('tbody button')!.click(); await fixture.whenStable();
  expect(root.textContent).toContain(entry.summary); expect(root.querySelector('pre')?.textContent).toContain('redacted metadata');
});

it.each([null, 'zh-TW'] as const)('saves General through Settings and applies the returned default unless a browser choice exists (%s)', async stored => {
  if (stored) localStorage.setItem('npc.language', stored);
  const fetchMock = mockFetch((path, init) => path === '/settings' && init?.method === 'PATCH' ? Response.json({ item: { ...settingsFixture, general: { language: 'en' } }, apply: { generationId: null, status: 'unchanged' } }) : undefined);
  TestBed.configureTestingModule({ providers: [provideRouter([])] }); TestBed.inject(SessionStore).set(sessionFixture);
  const fixture = TestBed.createComponent(SettingsComponent); await fixture.whenStable(); const root = fixture.nativeElement as HTMLElement;
  expect(root.querySelector('app-card h2')?.textContent).toBe('一般');
  expect(root.querySelector('#general-language-hint')?.textContent).toContain('Telegram、電子郵件通知及介面預設語言');
  const select = root.querySelector<HTMLSelectElement>('#general-language')!;
  expect(Array.from(select.options, option => [option.value, option.textContent])).toEqual([['zh-TW', '繁體中文'], ['en', 'English'], ['ja', '日本語']]);
  select.value = 'en'; select.dispatchEvent(new Event('change')); await fixture.componentInstance.save(); await fixture.whenStable();
  const call = fetchMock.mock.calls.find(([, init]) => init?.method === 'PATCH')!;
  expect(jsonBody(call[1])).toMatchObject({ general: { language: 'en' } });
  expect(TestBed.inject(I18nService).language()).toBe(stored ?? 'en'); expect(select.value).toBe('en');
  expect(localStorage.getItem('npc.language')).toBe(stored);
});

it.each(['admin', 'operator', 'viewer'] as const)('applies the server language on session bootstrap for %s without persisting a browser preference', async role => {
  mockFetch(path => path === '/session' ? Response.json({ ...sessionFixture, language: 'en', user: { ...sessionFixture.user, role } }) : undefined);
  TestBed.configureTestingModule({ providers: [provideRouter([])] });
  await TestBed.inject(SessionStore).bootstrap(TestBed.inject(ApiClient));
  expect(TestBed.inject(I18nService).language()).toBe('en'); expect(localStorage.getItem('npc.language')).toBeNull();
  TestBed.inject(SessionStore).clear(); expect(TestBed.inject(I18nService).language()).toBe('en');
});

it.each(['zh-TW', 'en'] as const)('keeps the explicit browser choice %s over the opposite server language', stored => {
  localStorage.setItem('npc.language', stored);
  TestBed.inject(SessionStore).set({ ...sessionFixture, language: stored === 'en' ? 'zh-TW' : 'en' });
  expect(TestBed.inject(I18nService).language()).toBe(stored);
});

it.each([
  { page: 'login', component: LoginComponent, language: 'zh-TW', label: '電子郵件地址' },
  { page: 'setup', component: SetupComponent, language: 'en', label: 'Email address' },
] as const)('shows the unauthenticated $page page in $language without creating a browser choice', async ({ component, language, label }) => {
  TestBed.configureTestingModule({ providers: [provideRouter([])] });
  const fixture = TestBed.createComponent<unknown>(component); await fixture.whenStable();
  expect((fixture.nativeElement as HTMLElement).textContent).toContain(label);
  expect(TestBed.inject(I18nService).language()).toBe(language); expect(localStorage.getItem('npc.language')).toBeNull();
});

it('keeps only the exact bootstrap description translated and displays DB-IP Lite in both languages', async () => {
  securityFetch(path => path === '/security/allowlists' ? Response.json([{ ...allowlistFixture, description: 'Private networks and loopback' }]) : undefined);
  const fixture = await renderP3(SecurityOperationsComponent, 'allowlists'), root = fixture.nativeElement as HTMLElement;
  fixture.componentInstance.chooseContainer('npc-private'); await fixture.whenStable();
  expect(root.textContent).toContain('私有網路與迴路位址');
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable(); expect(root.textContent).toContain('Private networks and loopback');
  TestBed.resetTestingModule(); localStorage.clear(); securityFetch();
  const geo = await renderP3(SecuritySettingsComponent, 'visitor-ip'), geoRoot = geo.nativeElement as HTMLElement;
  expect(geoRoot.textContent).toContain('DB-IP Lite'); TestBed.inject(I18nService).setLanguage('en'); await geo.whenStable();
  expect(geoRoot.textContent).toContain('DB-IP Lite'); expect(geoRoot.textContent).not.toContain('dbip-lite');
});
