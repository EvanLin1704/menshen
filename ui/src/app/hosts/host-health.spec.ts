import { TestBed } from '@angular/core/testing';
import type { ComponentFixture } from '@angular/core/testing';
import { ActivatedRoute, convertToParamMap, provideRouter } from '@angular/router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { HealthErrorSchema, healthErrorText } from '@npc/shared';
import type { HealthStatus } from '@npc/shared';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { I18nService } from '../core/i18n/i18n';
import { zhTWHealth } from '../core/i18n/zh-TW.health';
import { ConfirmTestHost } from '../ui/confirm/confirm.testing';
import { ToastService } from '../ui/toast/toast.service';
import { fetchPath, jsonBody } from '../updates/testing';
import { createHostForm, hostBody, HostFormComponent } from './host-form';
import { HostChanges } from './host-changes';
import { HostListComponent } from './host-list';
import type { HostKind } from './host-model';
import { channelsFixture, mockFetch, pageOf, proxyFixture, redirectFixture, render, streamFixture } from './testing';

const stamp = '2026-12-25T06:03:00.000Z';
const status = (more: Partial<HealthStatus> = {}): HealthStatus => ({ kind: 'proxy', id: 1, state: 'up', since: stamp, checkedAt: stamp, error: null, httpStatus: 200, ...more });
const broken = () => Response.json({ error: { code: 'internal', message: 'Broken' } }, { status: 500 });
const applied = { generationId: 2, status: 'applied' };
const checkedProxy = { ...proxyFixture, healthCheck: true, healthCheckPath: '/status?full=1' }, checkedStream = { ...streamFixture, healthCheck: true };
const requests = (mock: ReturnType<typeof mockFetch>, path: string) => mock.mock.calls.filter(([url]) => fetchPath(url).replace('/api/v1', '') === path).length;
const rootOf = (fixture: ComponentFixture<unknown>) => fixture.nativeElement as HTMLElement;
const textOf = (root: HTMLElement, selector: string) => root.querySelector(selector)?.textContent?.replace(/\s+/g, ' ').trim();
const settle = async (fixture: ComponentFixture<unknown>) => { fixture.detectChanges(); await fixture.whenStable(); fixture.detectChanges(); };
const patched = (mock: ReturnType<typeof mockFetch>) => jsonBody(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH').at(-1)?.[1]);

beforeEach(() => localStorage.setItem('npc.language', 'en'));
afterEach(() => { vi.useRealTimers(); localStorage.clear(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe('health check in the host form (HC1)', () => {
  it('sends the switch and the path for a proxy host, only the switch for a stream, neither for the other kinds', () => {
    const form = createHostForm();
    expect(hostBody('proxy', form.getRawValue())).toMatchObject({ healthCheck: false, healthCheckPath: '/' });
    form.patchValue({ healthCheck: true, healthCheckPath: '/status?full=1' });
    expect(hostBody('proxy', form.getRawValue())).toMatchObject({ healthCheck: true, healthCheckPath: '/status?full=1' });
    const stream = hostBody('streams', form.getRawValue()); expect(stream).toMatchObject({ healthCheck: true }); expect(stream).not.toHaveProperty('healthCheckPath');
    for (const kind of ['redirection', '404'] as const) expect(hostBody(kind, form.getRawValue())).not.toHaveProperty('healthCheck');
  });
  it('never sends a health check for a stream without TCP', () => {
    const form = createHostForm(); form.patchValue({ healthCheck: true, tcpForwarding: false, udpForwarding: true });
    expect(hostBody('streams', form.getRawValue())).toMatchObject({ tcpForwarding: false, healthCheck: false });
  });
  it('keeps a valid path while the check is off and drops an invalid one that nobody can see', () => {
    const form = createHostForm(); form.patchValue({ healthCheckPath: '/status' }); expect(hostBody('proxy', form.getRawValue())).toMatchObject({ healthCheckPath: '/status' });
    form.patchValue({ healthCheckPath: 'no slash' }); expect(hostBody('proxy', form.getRawValue())).toMatchObject({ healthCheck: false, healthCheckPath: '/' });
    form.patchValue({ healthCheck: true }); expect(hostBody('proxy', form.getRawValue())).toMatchObject({ healthCheckPath: 'no slash' });
  });
  it('loads the stored values, shows the path only while the switch is on and saves the change', async () => {
    const mock = mockFetch((path, init) => path !== '/proxy-hosts/1' ? undefined : Response.json(init?.method === 'PATCH' ? { item: checkedProxy, apply: applied } : checkedProxy));
    const fixture = await render(HostFormComponent, 'proxy', '1'), root = rootOf(fixture), toggle = root.querySelector<HTMLInputElement>('#health-check input[type=checkbox]')!;
    expect(toggle.checked).toBe(true); expect(root.querySelector<HTMLInputElement>('#health-check-path')?.value).toBe('/status?full=1');
    expect(textOf(root, '#health-check')).toContain('Any response with a status below 500 counts as healthy, including a login page.'); expect(textOf(root, '#health-check')).not.toContain('MySQL');
    toggle.click(); fixture.detectChanges(); expect(root.querySelector('#health-check-path')).toBeNull();
    toggle.click(); fixture.detectChanges(); fixture.componentInstance.form.controls.healthCheckPath.setValue('/ready');
    await fixture.componentInstance.save(); expect(patched(mock)).toMatchObject({ healthCheck: true, healthCheckPath: '/ready' });
  });
  it.each(['redirection', '404'] as const)('offers no health check for %s hosts', async kind => {
    const mock = mockFetch(), fixture = await render(HostFormComponent, kind, '1');
    expect(rootOf(fixture).querySelector('#health-check')).toBeNull(); expect(requests(mock, '/notifications/status')).toBe(0);
  });
  it('explains an invalid path in both languages, marks the Details tab and sends nothing', async () => {
    const mock = mockFetch(path => path === '/proxy-hosts/1' ? Response.json(checkedProxy) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1'), page = fixture.componentInstance, root = rootOf(fixture);
    const details = () => page.tabs().find(tab => tab.id === 'details')?.invalid;
    expect(details()).toBe(false); page.tab.set('tls');
    for (const path of ['status', '/a b', '/a#b', '/a\\b', '/a"b', `/${'a'.repeat(512)}`, '']) { page.form.controls.healthCheckPath.setValue(path); expect(page.form.invalid, path).toBe(true); }
    page.form.controls.healthCheckPath.setValue('/a b'); await page.save(); await settle(fixture);
    expect(details()).toBe(true); expect(page.tab()).toBe('details'); expect(mock.mock.calls.some(([, init]) => init?.method === 'PATCH')).toBe(false);
    expect(textOf(root, '#health-check .error')).toBe('Use a path starting with /, optionally with a query, at most 512 characters; no spaces, #, quotes or backslashes.');
    expect(textOf(root, 'app-form-errors')).toContain('Check path: ');
    TestBed.inject(I18nService).setLanguage('zh-TW'); await settle(fixture);
    expect(textOf(root, '#health-check .error')).toBe('請使用以 / 開頭的路徑，可附加查詢字串，最多 512 個字元；不得包含空白、#、引號或反斜線。'); expect(textOf(root, 'app-form-errors')).toContain('檢查路徑：');
    page.form.controls.healthCheckPath.setValue('/a'); expect(details()).toBe(false);
  });
  it('switches the check of a stream off with TCP, says why and offers it again with TCP', async () => {
    const mock = mockFetch((path, init) => path !== '/streams/1' ? undefined : Response.json(init?.method === 'PATCH' ? { item: { ...streamFixture, tcpForwarding: false, udpForwarding: true }, apply: applied } : { ...checkedStream, udpForwarding: true }));
    const fixture = await render(HostFormComponent, 'streams', '1'), page = fixture.componentInstance, root = rootOf(fixture);
    const toggle = root.querySelector<HTMLInputElement>('#health-check input')!, tcp = root.querySelector<HTMLInputElement>('input[formControlName=tcpForwarding]')!;
    expect(toggle.checked).toBe(true); expect(toggle.disabled).toBe(false); expect(root.querySelector('#health-check-path')).toBeNull();
    expect(textOf(root, '#health-check')).toContain('Check every minute whether the TCP port accepts connections and send a notification when it goes down or comes back.'); expect(textOf(root, '#health-check')).toContain('MySQL and MariaDB count each check as a failed connection');
    tcp.click(); fixture.detectChanges();
    expect(toggle.checked).toBe(false); expect(toggle.disabled).toBe(true); expect(textOf(root, '#health-check')).toBe('Health checkNeeds TCP. UDP cannot be checked.'); expect(page.form.dirty).toBe(true);
    tcp.click(); fixture.detectChanges(); expect(toggle.disabled).toBe(false); expect(toggle.checked).toBe(false);
    tcp.click(); await page.save(); expect(patched(mock)).toMatchObject({ tcpForwarding: false, udpForwarding: true, healthCheck: false });
  });
  it('opens a stored UDP stream with the switch off and disabled, without unsaved changes', async () => {
    mockFetch(path => path === '/streams/1' ? Response.json({ ...streamFixture, tcpForwarding: false, udpForwarding: true }) : undefined);
    const fixture = await render(HostFormComponent, 'streams', '1'), toggle = rootOf(fixture).querySelector<HTMLInputElement>('#health-check input')!;
    expect(toggle.checked).toBe(false); expect(toggle.disabled).toBe(true); expect(fixture.componentInstance.form.dirty).toBe(false); expect(fixture.componentInstance.form.valid).toBe(true);
  });
  it('stays read-only for an operator who does not own the stream', async () => {
    mockFetch(path => path === '/streams/1' ? Response.json({ ...checkedStream, ownerUserId: 2 }) : undefined);
    const fixture = await render(HostFormComponent, 'streams', '1', 'operator'), toggle = rootOf(fixture).querySelector<HTMLInputElement>('#health-check input')!;
    expect(toggle.checked).toBe(true); expect(toggle.disabled).toBe(true); expect(fixture.componentInstance.form.disabled).toBe(true);
  });
});

describe('missing notification channel (HC1)', () => {
  const warning = '#health-check .callout.warning';
  it.each([['proxy', checkedProxy], ['streams', checkedStream]] as const)('warns on a checked %s while no channel is enabled', async (kind, item) => {
    mockFetch(path => path === '/notifications/status' ? Response.json(channelsFixture(0)) : path === '/proxy-hosts/1' || path === '/streams/1' ? Response.json(item) : undefined);
    const fixture = await render(HostFormComponent, kind, '1'), root = rootOf(fixture);
    expect(textOf(root, warning)).toBe('No notification channel is enabled, so nobody will be notified. Set up a notification channel');
    expect(root.querySelector(`${warning} a`)?.getAttribute('href')).toBe('/notifications');
    TestBed.inject(I18nService).setLanguage('zh-TW'); await settle(fixture); expect(textOf(root, warning)).toBe('尚未啟用任何通知管道，因此不會有人收到通知。 設定通知管道');
    fixture.componentInstance.form.controls.healthCheck.setValue(false); fixture.detectChanges(); expect(root.querySelector(warning)).toBeNull();
  });
  it('says nothing when a channel is enabled', async () => {
    const mock = mockFetch(path => path === '/proxy-hosts/1' ? Response.json(checkedProxy) : undefined), fixture = await render(HostFormComponent, 'proxy', '1');
    expect(fixture.componentInstance.channelsEnabled()).toBe(1); expect(rootOf(fixture).querySelector(warning)).toBeNull();
    window.dispatchEvent(new Event('focus')); await settle(fixture); expect(requests(mock, '/notifications/status')).toBe(1);
  });
  it('keeps the form usable and silent when the status request fails', async () => {
    mockFetch(path => path === '/notifications/status' ? broken() : path === '/proxy-hosts/1' ? Response.json(checkedProxy) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1'), root = rootOf(fixture);
    expect(fixture.componentInstance.loaded()).toBe(true); expect(fixture.componentInstance.form.enabled).toBe(true); expect(root.querySelector(warning)).toBeNull();
    expect(root.querySelector('[role=alert]')).toBeNull(); expect(TestBed.inject(ToastService).items()).toEqual([]);
  });
  it('drops the warning when the window regains focus after a channel was enabled', async () => {
    let enabled = 0; mockFetch(path => path === '/notifications/status' ? Response.json(channelsFixture(enabled)) : path === '/proxy-hosts/1' ? Response.json(checkedProxy) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1'), root = rootOf(fixture); expect(root.querySelector(warning)).not.toBeNull();
    enabled = 1; window.dispatchEvent(new Event('focus')); await vi.waitFor(() => expect(fixture.componentInstance.channelsEnabled()).toBe(1)); await settle(fixture); expect(root.querySelector(warning)).toBeNull();
  });
});

describe('health in the host list (HC1)', () => {
  const badge = 'tbody app-badge.health';
  const list = (item: unknown, items: HealthStatus[]) => mockFetch(path => path === '/health-checks' ? Response.json({ items }) : path === '/proxy-hosts' || path === '/streams' ? Response.json(pageOf([item])) : undefined);
  it.each([
    ['up', [status()], 'success', 'Healthy', '正常'], ['down', [status({ state: 'down', error: 'refused', httpStatus: null })], 'danger', 'Down', '異常'],
    ['pending', [status({ state: 'pending', since: null, httpStatus: null })], 'neutral', 'Checking', '檢查中'], ['unknown', [status({ id: 9 }), status({ kind: 'stream' })], 'neutral', 'Checking', '檢查中'],
  ] as const)('shows a proxy host that is %s in both languages', async (_state, items, tone, en, zh) => {
    list(checkedProxy, [...items]); const fixture = await render(HostListComponent), root = rootOf(fixture);
    expect(textOf(root, badge)).toBe(en); expect(root.querySelector(badge)?.getAttribute('data-tone')).toBe(tone); expect(textOf(root, 'tbody .status')).toBe('Enabled');
    TestBed.inject(I18nService).setLanguage('zh-TW'); await settle(fixture); expect(textOf(root, badge)).toBe(zh);
  });
  it('shows the reason and the start of an outage as text and the start of a healthy period as a title', async () => {
    list(checkedStream, [status({ state: 'up' }), status({ kind: 'stream', state: 'down', error: 'http_status', httpStatus: 502 })]);
    const fixture = await render(HostListComponent, 'streams'), root = rootOf(fixture), i18n = TestBed.inject(I18nService);
    const since = () => i18n.date(stamp, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
    const notes = () => [...root.querySelectorAll('.health-note small')].map(item => item.textContent);
    expect(notes()).toEqual(['answered HTTP 502', `Since ${since()}`]); expect(root.querySelector(badge)?.hasAttribute('title')).toBe(false);
    i18n.setLanguage('zh-TW'); await settle(fixture); expect(notes()).toEqual(['回應 HTTP 502', `自 ${since()} 起`]);
    TestBed.resetTestingModule(); vi.unstubAllGlobals(); localStorage.setItem('npc.language', 'en'); list(checkedProxy, [status()]);
    const healthy = rootOf(await render(HostListComponent)); expect(healthy.querySelector('.health-note')).toBeNull(); expect(healthy.querySelector(badge)?.getAttribute('title')).toMatch(/^Healthy since Dec 25, 2026/);
  });
  it.each(HealthErrorSchema.options)('names the reason %s', async error => {
    list(checkedProxy, [status({ state: 'down', since: null, error, httpStatus: null })]); const fixture = await render(HostListComponent), root = rootOf(fixture);
    expect(textOf(root, '.health-note')).toBe(healthErrorText(error, null, 'en')); TestBed.inject(I18nService).setLanguage('zh-TW'); await settle(fixture); expect(textOf(root, '.health-note')).toBe(healthErrorText(error, null, 'zh-TW'));
  });
  it.each([['without a check', proxyFixture], ['that is disabled', { ...checkedProxy, enabled: false }]])('shows no health for a host %s', async (_name, item) => {
    list(item, [status({ state: 'down', error: 'timeout' })]); const root = rootOf(await render(HostListComponent)); expect(root.querySelector(badge)).toBeNull(); expect(root.querySelector('.health-note')).toBeNull();
  });
  it('asks for no health on lists that have no checks', async () => {
    const mock = mockFetch(path => path === '/redirection-hosts' ? Response.json(pageOf([redirectFixture])) : undefined), fixture = await render(HostListComponent, 'redirection');
    document.dispatchEvent(new Event('visibilitychange')); await settle(fixture); expect(requests(mock, '/health-checks')).toBe(0);
  });
  it('still lists the hosts, without an error, when the health request fails', async () => {
    mockFetch(path => path === '/health-checks' ? broken() : path === '/proxy-hosts' ? Response.json(pageOf([checkedProxy])) : undefined);
    const root = rootOf(await render(HostListComponent)); expect(textOf(root, 'tbody')).toContain('proxy.example.test'); expect(textOf(root, badge)).toBe('Checking');
    expect(root.querySelector('[role=alert]')).toBeNull(); expect(TestBed.inject(ToastService).items()).toEqual([]);
  });
  it('asks again after a host is saved or toggled and with the refresh button', async () => {
    let items = [status({ state: 'pending', since: null })];
    const mock = mockFetch((path, init) => path === '/health-checks' ? Response.json({ items }) : init?.method === 'POST' ? Response.json({ item: { ...checkedProxy, enabled: path.endsWith('/enable') }, apply: applied }) : path === '/proxy-hosts' ? Response.json(pageOf([checkedProxy])) : undefined);
    const fixture = await render(HostListComponent), root = rootOf(fixture); expect(requests(mock, '/health-checks')).toBe(1);
    items = [status()]; TestBed.inject(HostChanges).saved('proxy', checkedProxy);
    await vi.waitFor(() => { fixture.detectChanges(); expect(textOf(root, badge)).toBe('Healthy'); }); expect(requests(mock, '/health-checks')).toBe(2);
    await fixture.componentInstance.toggle(checkedProxy); await settle(fixture); expect(requests(mock, '/health-checks')).toBe(3); expect(root.querySelector(badge)).toBeNull();
    await fixture.componentInstance.load(); expect(requests(mock, '/health-checks')).toBe(4);
  });
});

describe('periodic health refresh (HC1)', () => {
  async function watching(answer: () => Response, kind: HostKind = 'proxy') {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const visibility = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');
    const mock = mockFetch(path => path === '/health-checks' ? answer() : path === '/proxy-hosts' ? Response.json(pageOf([checkedProxy])) : undefined);
    TestBed.configureTestingModule({ imports: [HostListComponent, ConfirmTestHost], providers: [provideRouter([]), { provide: ActivatedRoute, useValue: { snapshot: { data: { kind }, paramMap: convertToParamMap({}) } } }] });
    TestBed.inject(SessionStore).set(sessionFixture);
    const fixture = TestBed.createComponent(HostListComponent), tick = async (ms: number) => { await vi.advanceTimersByTimeAsync(ms); fixture.detectChanges(); };
    const show = async (state: DocumentVisibilityState) => { visibility.mockReturnValue(state); document.dispatchEvent(new Event('visibilitychange')); await tick(0); };
    fixture.detectChanges(); await tick(0); await tick(0); return { mock, fixture, tick, show, root: rootOf(fixture), asked: () => requests(mock, '/health-checks') };
  }
  it('asks for the health alone every 30 seconds and shows the new state', async () => {
    let items = [status()]; const { mock, tick, root, asked } = await watching(() => Response.json({ items }));
    expect(asked()).toBe(1); expect(textOf(root, 'app-badge.health')).toBe('Healthy'); const hosts = () => mock.mock.calls.filter(([url]) => fetchPath(url).includes('/proxy-hosts')).length, before = hosts();
    await tick(29_000); expect(asked()).toBe(1);
    items = [status({ state: 'down', error: 'timeout', httpStatus: null })]; await tick(1_000); expect(asked()).toBe(2); expect(textOf(root, 'app-badge.health')).toBe('Down'); expect(textOf(root, '.health-note')).toContain('no answer within 10 seconds');
    await tick(30_000); expect(asked()).toBe(3); expect(hosts()).toBe(before);
  });
  it('keeps the last state through failed refreshes and goes on asking', async () => {
    let failing = false; const { tick, root, asked } = await watching(() => failing ? broken() : Response.json({ items: [status()] }));
    failing = true; await tick(30_000); await tick(30_000); expect(asked()).toBe(3); expect(textOf(root, 'app-badge.health')).toBe('Healthy');
    expect(root.querySelector('[role=alert]')).toBeNull(); expect(TestBed.inject(ToastService).items()).toEqual([]);
  });
  it('leaves the session alone when a refresh is refused', async () => {
    let expired = false; const { tick, asked } = await watching(() => expired ? Response.json({ error: { code: 'unauthenticated', message: 'Authentication required' } }, { status: 401 }) : Response.json({ items: [] }));
    expired = true; await tick(30_000); expect(asked()).toBe(2); expect(TestBed.inject(SessionStore).user()).not.toBeNull();
  });
  it('pauses while the page is hidden and asks at once when it is visible again', async () => {
    const { tick, show, asked } = await watching(() => Response.json({ items: [status()] }));
    await show('hidden'); await tick(120_000); expect(asked()).toBe(1);
    await show('visible'); expect(asked()).toBe(2); await tick(30_000); expect(asked()).toBe(3);
  });
  it('stops when the list is left', async () => {
    const { fixture, asked } = await watching(() => Response.json({ items: [status()] }));
    fixture.destroy(); await vi.advanceTimersByTimeAsync(120_000); document.dispatchEvent(new Event('visibilitychange')); await vi.advanceTimersByTimeAsync(0); expect(asked()).toBe(1);
  });
});

it('has a Chinese text for every health string', () => {
  for (const [en, zh] of Object.entries(zhTWHealth)) { expect(zh, en).toMatch(/\p{Script=Han}/u); expect(en).not.toMatch(/\p{Script=Han}/u); }
});
