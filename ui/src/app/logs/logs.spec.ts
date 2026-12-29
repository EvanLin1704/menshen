import { TestBed } from '@angular/core/testing';
import type { ComponentFixture } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { AccessLogPageSchema } from '@npc/shared';
import type { AccessLogPage } from '@npc/shared';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { I18nService } from '../core/i18n/i18n';
import { mockFetch, settingsFixture } from '../hosts/testing';
import { BusiestHostsCardComponent } from '../pages/dashboard/busiest-hosts-card';
import { ShellComponent } from '../shell/shell';
import { LogsComponent } from './logs';
import { logsRoutes } from './logs.routes';
import { blockedEntry, httpEntry, httpPage, redirectEntry, streamEntry, streamPage } from './testing';

type Role = 'admin' | 'operator' | 'viewer';
const calls = (mock: ReturnType<typeof mockFetch>) => mock.mock.calls.map(([input]) => new URL(input as string, 'http://npc.test'));
const logCalls = (mock: ReturnType<typeof mockFetch>) => calls(mock).filter(url => url.pathname === '/api/v1/logs/access');
async function settle(fixture: ComponentFixture<unknown>): Promise<void> {
  for (let i = 0; i < 4; i++) { await fixture.whenStable(); await new Promise(resolve => setTimeout(resolve)); fixture.detectChanges(); }
}
async function render(role: Role = 'admin'): Promise<ComponentFixture<LogsComponent>> {
  await TestBed.configureTestingModule({ imports: [LogsComponent], providers: [provideRouter([])] }).compileComponents();
  TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
  const fixture = TestBed.createComponent(LogsComponent); await settle(fixture); return fixture;
}
function logsFetch(pages: (url: URL) => AccessLogPage, extra: (path: string, init?: RequestInit) => Response | undefined = () => undefined) {
  return mockFetch((path, init) => {
    const url = new URL(path, 'http://npc.test');
    if (url.pathname === '/logs/access') return url.search ? Response.json(AccessLogPageSchema.parse(pages(url))) : undefined;
    return extra(path, init);
  });
}

beforeEach(() => localStorage.clear());
afterEach(() => { localStorage.clear(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

describe('access log page', () => {
  it('loads HTTP requests first, then TCP/UDP stream sessions from the second tab', async () => {
    const fetch = logsFetch(url => url.searchParams.get('kind') === 'stream' ? streamPage([streamEntry]) : httpPage([blockedEntry, httpEntry]));
    const fixture = await render(), root = fixture.nativeElement as HTMLElement;
    const first = logCalls(fetch)[0]!;
    expect(first.searchParams.get('kind')).toBe('http'); expect(first.searchParams.get('limit')).toBe('100'); expect(first.searchParams.has('cursor')).toBe(false);
    const rows = root.querySelectorAll('tbody tr.t-row');
    expect(rows).toHaveLength(2);
    expect(rows[0]!.textContent).toContain('198.51.100.8'); expect(rows[0]!.textContent).toContain('403'); expect(rows[0]!.textContent).toContain('已擋下');
    expect(rows[1]!.textContent).toContain('proxy.example.test'); expect(rows[1]!.textContent).toContain('GET'); expect(rows[1]!.textContent).toContain('/normal?page=1');
    expect(rows[1]!.querySelector('.code')?.textContent).toBe('TW'); expect(rows[1]!.textContent).not.toContain('已擋下');
    expect(rows[1]!.querySelector('a[href="/hosts/proxy/1/edit"]')).not.toBeNull();
    expect(root.querySelector('.meta')?.textContent).toContain('保留 7 天'); expect(root.querySelector('.meta')?.textContent).toContain('紀錄檔共');
    root.querySelector<HTMLButtonElement>('#logs-tab-stream')!.click(); await settle(fixture);
    expect(logCalls(fetch).at(-1)!.searchParams.get('kind')).toBe('stream');
    const stream = root.querySelectorAll('tbody tr.t-row');
    expect(stream).toHaveLength(1);
    expect(stream[0]!.textContent).toContain('連接埠 3306'); expect(stream[0]!.textContent).toContain('TCP'); expect(stream[0]!.textContent).toContain('192.0.2.4:3306');
    expect(root.querySelector('#logs-stopped')).toBeNull(); expect(root.querySelector('#logs-target')?.textContent).toContain('所有串流');
  });

  it('turns the filter form into a validated query string and keeps the shared filters when the tab changes', async () => {
    const fetch = logsFetch(url => url.searchParams.get('kind') === 'stream' ? streamPage([]) : httpPage([httpEntry, redirectEntry]));
    const fixture = await render(), page = fixture.componentInstance;
    page.form.patchValue({ from: '2026-11-20T08:00', to: '2026-11-20T12:30', ip: '198.51.100.0/24', target: 'proxy:1', status: '4xx', stopped: true, q: ' admin ' });
    await page.filter(); await settle(fixture);
    const url = logCalls(fetch).at(-1)!;
    expect(Object.fromEntries(url.searchParams)).toEqual({
      kind: 'http', from: new Date('2026-11-20T08:00').toISOString(), to: new Date('2026-11-20T12:30').toISOString(), ip: '198.51.100.0/24',
      hostId: '1', hostKind: 'proxy', status: '4xx', stopped: 'true', q: 'admin', limit: '100',
    });
    expect(page.http()).toEqual([httpEntry]);
    page.form.patchValue({ status: 'code', code: 404 }); await page.filter();
    expect(logCalls(fetch).at(-1)!.searchParams.get('status')).toBe('404');
    const before = logCalls(fetch).length;
    page.form.patchValue({ ip: 'not-an-address' }); await page.filter(); fixture.detectChanges();
    expect(logCalls(fetch)).toHaveLength(before);
    expect((fixture.nativeElement as HTMLElement).querySelector('#logs-ip')?.getAttribute('aria-invalid')).toBe('true');
    page.form.patchValue({ ip: '198.51.100.0/24', from: '2026-11-21T00:00' }); await page.filter(); fixture.detectChanges();
    expect(logCalls(fetch)).toHaveLength(before); expect(page.form.invalid).toBe(true);
    page.form.patchValue({ from: '' }); await page.filter();
    page.selectKind('stream'); await settle(fixture);
    const stream = Object.fromEntries(logCalls(fetch).at(-1)!.searchParams);
    expect(stream['kind']).toBe('stream'); expect(stream['ip']).toBe('198.51.100.0/24'); expect(stream['status']).toBe('404');
    expect(stream['hostId']).toBeUndefined(); expect(stream['stopped']).toBeUndefined(); expect(stream['q']).toBeUndefined(); expect(page.form.controls.q.value).toBe('');
    page.form.patchValue({ target: 'stream:1' }); await page.filter();
    expect(logCalls(fetch).at(-1)!.searchParams.get('streamId')).toBe('1');
    await page.clear();
    expect(Object.fromEntries(logCalls(fetch).at(-1)!.searchParams)).toEqual({ kind: 'stream', limit: '100' });
  });

  it('appends the next page with the cursor and the same filters, and offers to continue a search stopped by its time limit', async () => {
    const fetch = logsFetch(url => {
      const cursor = url.searchParams.get('cursor');
      if (!cursor) return httpPage(Array.from({ length: 100 }, () => httpEntry), { nextCursor: 'cursor-1', truncated: true });
      if (cursor === 'cursor-1') return httpPage([blockedEntry], { nextCursor: 'cursor-2', truncated: true, scannedBytes: 67108864 });
      return httpPage([redirectEntry]);
    });
    const fixture = await render(), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    page.form.patchValue({ q: 'normal' }); await page.filter(); await settle(fixture);
    expect(root.querySelector('.more button')?.textContent).toContain('載入更多');
    root.querySelector<HTMLButtonElement>('.more button')!.click(); await settle(fixture);
    const second = logCalls(fetch).at(-1)!;
    expect(second.searchParams.get('cursor')).toBe('cursor-1'); expect(second.searchParams.get('q')).toBe('normal');
    expect(root.querySelectorAll('tbody tr.t-row')).toHaveLength(101);
    expect(root.textContent).toContain('到達時間上限'); expect(root.querySelector('.more button')?.textContent).toContain('繼續搜尋');
    root.querySelector<HTMLButtonElement>('.more button')!.click(); await settle(fixture);
    expect(logCalls(fetch).at(-1)!.searchParams.get('cursor')).toBe('cursor-2');
    expect(root.querySelectorAll('tbody tr.t-row')).toHaveLength(102); expect(root.querySelector('.toolbar')?.textContent).toContain('已顯示 102 筆符合的紀錄');
    expect(root.querySelector('.more button')).toBeNull(); expect(root.textContent).toContain('已顯示到最早的符合紀錄');
  });

  it('opens every field of a request in the detail dialog with quick actions for the address', async () => {
    const fetch = logsFetch(() => httpPage([blockedEntry, httpEntry]));
    const fixture = await render(), root = fixture.nativeElement as HTMLElement;
    root.querySelectorAll<HTMLTableRowElement>('tbody tr.t-row')[1]!.click(); await settle(fixture);
    const dialog = root.querySelector('dialog[aria-labelledby="log-detail-title"]')!;
    expect(dialog.hasAttribute('open')).toBe(true); expect(dialog.textContent).toContain('請求詳細資料');
    for (const text of ['curl/8.17.0', 'https://ref.example.test/', 'TLSv1.3', 'HTTP/1.1', '/normal?page=1', '198.51.100.7']) expect(dialog.textContent).toContain(text);
    expect(dialog.querySelector('pre')?.textContent).toContain('"upstreamStatus": "200"');
    expect(dialog.querySelector('a[href="/alerts?ip=198.51.100.7"]')).not.toBeNull();
    expect(dialog.textContent).not.toContain('已被 CrowdSec 擋下');
    fixture.componentInstance.detail().close(); await settle(fixture);
    root.querySelectorAll<HTMLTableRowElement>('tbody tr.t-row')[0]!.click(); await settle(fixture);
    expect(dialog.textContent).toContain('已被 CrowdSec 擋下'); expect(dialog.textContent).toContain('未轉送'); expect(dialog.textContent).toContain('未加密');
    [...dialog.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent.includes('只看此位址'))!.click(); await settle(fixture);
    expect(dialog.hasAttribute('open')).toBe(false);
    expect(logCalls(fetch).at(-1)!.searchParams.get('ip')).toBe('198.51.100.8');
    expect(root.querySelector<HTMLInputElement>('#logs-ip')!.value).toBe('198.51.100.8');
  });

  it('shows stream session details with the meaning of the stream status', async () => {
    logsFetch(url => url.searchParams.get('kind') === 'stream' ? streamPage([{ ...streamEntry, status: 502, upstream: null }]) : httpPage([]));
    const fixture = await render(), root = fixture.nativeElement as HTMLElement;
    fixture.componentInstance.selectKind('stream'); await settle(fixture);
    root.querySelector<HTMLTableRowElement>('tbody tr.t-row')!.click(); await settle(fixture);
    const dialog = root.querySelector('dialog[aria-labelledby="log-detail-title"]')!;
    expect(dialog.textContent).toContain('串流連線詳細資料'); expect(dialog.textContent).toContain('無法連到上游'); expect(dialog.textContent).toContain('未連上');
    expect(dialog.textContent).toContain('從用戶端收到'); expect(dialog.textContent).toContain('84 B');
  });

  it('saves log settings from the admin dialog with only the changed fields and reloads the list', async () => {
    let body: unknown = null, retentionDays = 7;
    const fetch = logsFetch(() => httpPage([], { retentionDays }), (path, init) => {
      if (path !== '/settings' || init?.method !== 'PATCH') return undefined;
      body = JSON.parse(init.body as string); retentionDays = 14;
      return Response.json({ item: { ...settingsFixture, logs: { enabled: true, retentionDays: 14, maxTotalMiB: 2048 } }, apply: { generationId: null, status: 'unchanged' } });
    });
    const fixture = await render(), root = fixture.nativeElement as HTMLElement;
    [...root.querySelectorAll<HTMLButtonElement>('app-page-header button')].find(button => button.textContent.includes('紀錄設定'))!.click(); await settle(fixture);
    const dialog = root.querySelector('dialog[aria-labelledby="log-settings-title"]')!;
    expect(dialog.hasAttribute('open')).toBe(true);
    const retention = dialog.querySelector<HTMLInputElement>('#logs-retention')!, size = dialog.querySelector<HTMLInputElement>('#logs-size')!;
    expect(retention.value).toBe('7'); expect(size.value).toBe('1024'); expect(dialog.textContent).toContain('約 1 GiB');
    const save = dialog.querySelector<HTMLButtonElement>('button[type=submit]')!; expect(save.disabled).toBe(true);
    size.value = '20000'; size.dispatchEvent(new Event('input')); await settle(fixture);
    expect(save.disabled).toBe(true);
    retention.value = '14'; retention.dispatchEvent(new Event('input')); size.value = '2048'; size.dispatchEvent(new Event('input')); await settle(fixture);
    expect(dialog.textContent).toContain('約 2 GiB'); expect(save.disabled).toBe(false);
    const before = logCalls(fetch).length;
    save.click(); await settle(fixture);
    expect(body).toEqual({ logs: { retentionDays: 14, maxTotalMiB: 2048 } });
    expect(dialog.hasAttribute('open')).toBe(false);
    expect(logCalls(fetch).length).toBe(before + 1); expect(root.querySelector('.meta')?.textContent).toContain('保留 14 天');
  });

  it('says when logging is off and lets an admin turn it back on', async () => {
    let enabled = false, body: unknown = null;
    logsFetch(() => httpPage([], { enabled, oldestAt: null }), (path, init) => {
      if (path !== '/settings' || init?.method !== 'PATCH') return undefined;
      body = JSON.parse(init.body as string); enabled = true;
      return Response.json({ item: settingsFixture, apply: { generationId: 9, status: 'applied' } });
    });
    const fixture = await render(), root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('.callout.off')?.textContent).toContain('連線紀錄已關閉'); expect(root.querySelector('.meta')?.textContent).toContain('目前還沒有紀錄檔');
    root.querySelector<HTMLButtonElement>('.callout.off button')!.click(); await settle(fixture);
    expect(body).toEqual({ logs: { enabled: true } }); expect(root.querySelector('.callout.off')).toBeNull();
  });

  it('gives viewers the records without settings or editor links', async () => {
    logsFetch(url => url.searchParams.get('kind') === 'stream' ? streamPage([streamEntry]) : httpPage([httpEntry], { enabled: false }));
    const fixture = await render('viewer'), root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('tbody tr.t-row')?.textContent).toContain('proxy.example.test');
    expect(root.querySelector('a[href^="/hosts/"]')).toBeNull();
    expect([...root.querySelectorAll('app-page-header button')].some(button => button.textContent.includes('紀錄設定'))).toBe(false);
    expect(root.querySelector('.callout.off button')).toBeNull(); expect(root.querySelector('.callout.off')?.textContent).toContain('請管理員開啟');
  });

  it('opens pre-filtered from a link and renders in English too', async () => {
    const fetch = logsFetch(() => httpPage([blockedEntry]));
    TestBed.configureTestingModule({ providers: [provideRouter([{ path: 'logs', children: logsRoutes }])] });
    TestBed.inject(SessionStore).set(sessionFixture);
    const harness = await RouterTestingHarness.create('/logs?ip=198.51.100.8&stopped=true&status=4xx');
    await harness.fixture.whenStable(); await new Promise(resolve => setTimeout(resolve)); harness.detectChanges();
    expect(Object.fromEntries(logCalls(fetch)[0]!.searchParams)).toEqual({ kind: 'http', ip: '198.51.100.8', status: '4xx', stopped: 'true', limit: '100' });
    TestBed.inject(I18nService).setLanguage('en'); await harness.fixture.whenStable(); harness.detectChanges();
    const root = harness.routeNativeElement!;
    expect(root.querySelector('h1')?.textContent).toBe('Access log'); expect(root.textContent).toContain('Blocked only'); expect(root.querySelector('tbody')?.textContent).toContain('Blocked');
  });
});

describe('ways to the access log', () => {
  it('shows the navigation entry right after Metrics for a viewer', async () => {
    await TestBed.configureTestingModule({ imports: [ShellComponent], providers: [provideRouter([])] }).compileComponents();
    TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role: 'viewer' } });
    const fixture = TestBed.createComponent(ShellComponent); await fixture.whenStable();
    const links = [...(fixture.nativeElement as HTMLElement).querySelectorAll('nav a')].map(link => link.getAttribute('href'));
    expect(links.slice(0, 3)).toEqual(['/dashboard', '/metrics', '/logs']);
    expect((fixture.nativeElement as HTMLElement).querySelector('nav a[href="/logs"]')?.textContent).toContain('連線紀錄');
  });
  it('links the dashboard busiest-hosts card to the access log next to metrics', async () => {
    await TestBed.configureTestingModule({ imports: [BusiestHostsCardComponent], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(BusiestHostsCardComponent); await fixture.whenStable(); fixture.detectChanges();
    const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('a[href="/logs"]')?.textContent).toContain('查看連線紀錄'); expect(root.querySelector('a[href="/metrics"]')).not.toBeNull();
  });
});
