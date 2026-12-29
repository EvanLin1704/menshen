import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, Router, convertToParamMap, provideRouter } from '@angular/router';
import type { Type } from '@angular/core';
import type { Certificate } from '@npc/shared';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { ConfirmTestHost } from '../ui/confirm/confirm.testing';
import { certificateFixture, pageOf, proxyFixture, settingsFixture } from '../hosts/testing';
import { navigationFor } from '../shell/navigation';
import { DashboardComponent } from '../pages/dashboard/dashboard';
import { SecurityOperationsComponent } from './operations';
import { SecurityListPageComponent } from './list-page';
import { alertsRoutes, allowlistRoutes, blocklistRoutes } from './lists.routes';
import { SecuritySettingsComponent } from './settings';
import { SecurityLayoutComponent } from './security-layout';
import { movedPages, securityPages, securityRoutes } from './security.routes';
import { alertFixture, alertPageOf, allowlistFixture, applyFixture, decisionFixture, fetchUrl, geoFixture, proxiesFixture, securityFetch, stamp } from './testing';
import { WafExclusionsComponent } from './waf-exclusions';
import { answerConfirm, mountConfirm } from '../ui/confirm/confirm.testing';

async function render<T>(component: Type<T>, page = 'overview', role: 'admin' | 'operator' | 'viewer' = 'admin') {
  await TestBed.configureTestingModule({ imports: [component, ConfirmTestHost], providers: [provideRouter([]), { provide: ActivatedRoute, useValue: { snapshot: { data: { page, list: page }, fragment: null as string | null, paramMap: convertToParamMap({}) } } }] }).compileComponents();
  TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
  const fixture = TestBed.createComponent(component); await fixture.whenStable(); fixture.detectChanges(); return fixture;
}
const jsonBody = (init?: RequestInit): unknown => JSON.parse(init?.body as string) as unknown;
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe('Security pages', () => {
  it('shows the engine, the WAF modes and the network sources in one dashboard card with links to their settings', async () => {
    securityFetch(path => path === '/nginx/status' ? Response.json({ running: true, pid: 1, restarts: 0, currentGeneration: 8, lastApply: null, drift: { detected: false, files: [] } }) : path === '/healthz' ? Response.json({ status: 'ok', version: 'test', uptimeSeconds: 1 }) : undefined);
    const fixture = await render(DashboardComponent); const root = fixture.nativeElement as HTMLElement, card = root.querySelector('app-security-card')!;
    expect([...card.querySelectorAll('.checks .status.on')].map(item => item.textContent)).toEqual(['CrowdSec', 'Local API', 'Bouncer']);
    expect(card.querySelector('.checks li')?.getAttribute('title')).toBe('PID 42 · 0 restarts');
    expect(card.querySelector('.modes')?.textContent).toContain('1 block'); expect(card.textContent).toContain('1 upgrades available');
    expect([...card.querySelectorAll('dl.kv a')].map(link => link.getAttribute('href'))).toEqual(['/security/crowdsec', '/security/visitor-ip#geoip', '/security/visitor-ip#trusted-proxies']);
    expect(card.querySelector('a[appButton][href="/security"]')?.textContent).toContain('Security settings');
    expect(card.querySelector('button[aria-label="Refresh security"]')).not.toBeNull();
  });
  it.each(['decisions', 'alerts', 'allowlists', 'hub'])('renders %s from validated fetch data', async page => {
    securityFetch(); const fixture = await render(SecurityOperationsComponent, page); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('table')).not.toBeNull();
    expect(root.textContent).toContain(page === 'decisions' ? decisionFixture.value : page === 'alerts' ? alertFixture.scenario : page === 'allowlists' ? allowlistFixture.description : 'Upgradable');
    expect(root.querySelector('script')).toBeNull();
    if (page === 'hub') { expect(root.querySelector('.status.warning')?.textContent).toBe('Upgradable'); expect(root.querySelector('td.newer')?.textContent?.trim()).toBe('1.1'); }
  });
  it.each(['waf', 'crowdsec', 'visitor-ip', 'admin'])('renders %s settings for viewers without mutations', async page => {
    const mock = securityFetch(); const fixture = await render(SecuritySettingsComponent, page, 'viewer'); const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain('Read only'); expect(root.querySelector('button[type=submit]')).toBeNull();
    await fixture.componentInstance.save(); await fixture.componentInstance.update('geoip'); expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
  });
  it('shows DB-IP Lite attribution and CC BY 4.0 links', async () => {
    securityFetch(); const fixture = await render(SecuritySettingsComponent, 'visitor-ip'); const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain('DB-IP Lite'); expect(root.textContent).toContain('Creative Commons Attribution 4.0'); expect(root.querySelector('a[href="https://db-ip.com/"]')).not.toBeNull();
  });
  it('groups every setting under exactly one category', async () => {
    const place = new Map<string, string>();
    for (const page of ['waf', 'crowdsec', 'visitor-ip', 'admin']) {
      TestBed.resetTestingModule(); securityFetch(); const fixture = await render(SecuritySettingsComponent, page); const root = fixture.nativeElement as HTMLElement;
      for (const panel of root.querySelectorAll('.panel')) for (const control of panel.querySelectorAll('[formcontrolname]')) { const name = control.getAttribute('formcontrolname')!, key = panel.id === 'admin-host' ? `adminHost.${name}` : panel.id === 'geoip' ? `geoip.${name}` : name; expect(place.get(key) ?? page).toBe(page); place.set(key, page); }
    }
    expect(Object.fromEntries(place)).toMatchObject({ paranoiaLevel: 'waf', appsecFailureAction: 'waf', appsecBodyLimitBytes: 'waf', captchaEnabled: 'waf', communityBlocklist: 'crowdsec', consoleEnrolKey: 'crowdsec',
      manual: 'visitor-ip', cloudflare: 'visitor-ip', proxyProtocolIn: 'visitor-ip', 'geoip.enabled': 'visitor-ip', privacyLogging: 'visitor-ip', 'adminHost.enabled': 'admin', passkeyLogin: 'admin' });
  });
  it('keeps only settings under Security and opens the WAF settings first', () => {
    const children = securityRoutes.at(-1)?.children ?? [];
    expect(children.map(route => route.path)).toEqual(['', 'waf/protection', ...securityPages.map(([path]) => path)]);
    expect(children[0]?.redirectTo).toBe('waf');
    expect(securityPages.map(([path]) => path)).toEqual(['waf', 'ips', 'crowdsec', 'visitor-ip', 'admin']);
  });
  it('sends the old addresses to the new pages and keeps the alert filter', async () => {
    await TestBed.configureTestingModule({ providers: [provideRouter([{ path: 'security', children: securityRoutes }, { path: '**', children: [] }])] }).compileComponents();
    const router = TestBed.inject(Router);
    for (const [path, target, section] of movedPages.filter(([, target]) => !target.startsWith('/security'))) { await router.navigateByUrl(`/security/${path}`); expect(router.url).toBe(section ? `${target}#${section}` : target); }
    expect(Object.fromEntries(movedPages.map(([path, target, section]) => [path, section ? `${target}#${section}` : target]))).toMatchObject({ captcha: '/security/waf#captcha', hub: '/security/crowdsec', geoip: '/security/visitor-ip#geoip', 'trusted-proxies': '/security/visitor-ip#trusted-proxies', 'admin-host': '/security/admin#admin-host' });
    await router.navigateByUrl('/security/alerts?ip=192.0.2.1'); expect(router.url).toBe('/alerts?ip=192.0.2.1');
  });
  it.each([['Blocklist', '/blocklist', blocklistRoutes, 'decisions'], ['Allowlist', '/allowlist', allowlistRoutes, 'allowlists'], ['Alerts', '/alerts', alertsRoutes, 'alerts']] as const)('has %s in the menu for every role, as a page of its own', async (label, path, routes, page) => {
    for (const role of ['admin', 'operator', 'viewer'] as const) expect(navigationFor(role).find(entry => entry.path === path)).toMatchObject({ label, group: 'PROTECTION' });
    const data = routes[0]!.data!; expect(data).toMatchObject({ list: page, title: label });
    securityFetch();
    await TestBed.configureTestingModule({ imports: [SecurityListPageComponent, ConfirmTestHost], providers: [provideRouter([]), { provide: ActivatedRoute, useValue: { snapshot: { data, paramMap: convertToParamMap({}), queryParamMap: convertToParamMap({}) } } }] }).compileComponents();
    TestBed.inject(SessionStore).set(sessionFixture);
    const fixture = TestBed.createComponent(SecurityListPageComponent); await fixture.whenStable(); fixture.detectChanges(); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('app-page-header h1')?.textContent).toBe(label); expect(root.querySelector('app-page-header p')?.textContent).toBe(data['description']);
    expect(root.querySelector('table')).not.toBeNull(); expect(root.querySelector('nav.tabs')).toBeNull();
  });
  it('puts the section header above a global .tabs bar of router links', async () => {
    await TestBed.configureTestingModule({ imports: [SecurityLayoutComponent], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(SecurityLayoutComponent); fixture.detectChanges(); await fixture.whenStable(); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('app-page-header h1')?.textContent).toBe('Security settings');
    expect([...root.querySelectorAll('nav.tabs > a')].map(link => link.getAttribute('href'))).toEqual(securityPages.map(([page]) => `/security/${page}`));
    expect(root.querySelector('nav.tabs')?.getAttribute('aria-label')).toBe('Security categories');
  });
});

describe('Decisions, allowlists and hub operations', () => {
  it('validates CIDRs and durations before creating a decision', async () => {
    const mock = securityFetch((_path, init) => init?.method === 'POST' ? Response.json(decisionFixture) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'decisions'); const page = fixture.componentInstance;
    vi.spyOn(page.editor()!, 'close').mockImplementation(() => undefined);
    for (const duration of ['0s', '31d', '1h30m', '1H']) { page.decisionForm.setValue({ value: '192.0.2.1', type: 'ban', duration, reason: '' }); expect(page.decisionForm.invalid).toBe(true); }
    page.decisionForm.patchValue({ value: '192.0.2.1/99', duration: '4h' }); await page.createDecision(); expect(mock.mock.calls.filter(([, init]) => init?.method === 'POST')).toHaveLength(0);
    page.decisionForm.patchValue({ value: '192.0.2.0/24', duration: '30d' }); await page.createDecision();
    const call = mock.mock.calls.find(([, init]) => init?.method === 'POST')!; expect(jsonBody(call[1])).toEqual({ value: '192.0.2.0/24', type: 'ban', duration: '30d', reason: '' }); expect(new Headers(call[1]?.headers).get('X-CSRF-Token')).toBe(sessionFixture.csrfToken);
  });
  it.each(['203.0.113.9', '192.0.2.0/24'])('unbans %s from the row button through confirmation, POST, reload and notice', async value => {
    let decisions = [{ ...decisionFixture, value }];
    const mock = securityFetch((path, init) => {
      if (path === '/security/decisions/unban' && init?.method === 'POST') { decisions = []; return new Response(null, { status: 204 }); }
      if (path.startsWith('/security/decisions?') && init?.method === 'GET') return Response.json(pageOf(decisions));
      return undefined;
    });
    const fixture = await render(SecurityOperationsComponent, 'decisions'); const root = fixture.nativeElement as HTMLElement;
    const confirmation = await mountConfirm();
    expect(root.querySelector('.stack.tight > p.hint')?.textContent).toBe('Each address is listed once, even with several bans; unbanning removes all of them.');
    const button = root.querySelector<HTMLButtonElement>('tbody button')!;
    expect(button.getAttribute('aria-label')).toBe(`Unban ${value}`); expect(button.title).toBe('Unban address'); expect(button.querySelector('app-icon')).not.toBeNull(); button.click();
    confirmation.detectChanges(); await confirmation.whenStable(); confirmation.detectChanges();
    const dialog = (confirmation.nativeElement as HTMLElement).querySelector('dialog')!;
    expect(dialog.open).toBe(true);
    expect(dialog.textContent).toContain(`Unban ${value}? Every ban on this address is removed.`);
    expect(dialog.querySelector('[data-confirm-accept]')?.textContent?.trim()).toBe('Unban address');
    expect(mock.mock.calls.filter(([, init]) => init?.method === 'POST')).toHaveLength(0);
    await answerConfirm(confirmation, Promise.resolve()); await fixture.whenStable(); fixture.detectChanges();
    const call = mock.mock.calls.find(([, init]) => init?.method === 'POST')!;
    expect(fetchUrl(call[0])).toBe('/api/v1/security/decisions/unban'); expect(jsonBody(call[1])).toEqual({ value });
    expect(new Headers(call[1]?.headers).get('X-CSRF-Token')).toBe(sessionFixture.csrfToken);
    expect(mock.mock.calls.map(([, init]) => init?.method)).toEqual(['GET', 'POST', 'GET']);
    expect(root.textContent).toContain('Address unbanned.'); expect(fixture.componentInstance.decisions()).toEqual([]);
    expect(root.querySelector('tbody button')).toBeNull();
  });
  it('cancels an address unban without sending a mutation or reloading', async () => {
    const mock = securityFetch(); const fixture = await render(SecurityOperationsComponent, 'decisions');
    const confirmation = await mountConfirm();
    (fixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>('tbody button')!.click();
    await answerConfirm(confirmation, Promise.resolve(), false); await fixture.whenStable(); fixture.detectChanges();
    expect(mock.mock.calls.map(([, init]) => init?.method)).toEqual(['GET']);
    expect(fixture.componentInstance.notice()).toBe(''); expect(fixture.componentInstance.decisions()).toHaveLength(1);
  });
  it.each(['decisions', 'alerts'])('preserves exact %s filters and UTC dates across API pagination', async kind => {
    const mock = securityFetch(); const fixture = await render(SecurityOperationsComponent, kind); const page = fixture.componentInstance;
    page.filters.patchValue(kind === 'decisions' ? { value: '192.0.2.0/24', type: 'captcha', origin: 'cscli' } : { scenario: 'crowdsecurity/test', ip: '192.0.2.1', from: '2026-10-29T12:00', to: '2026-10-30T12:00' });
    await page.filter(); await page.load(2);
    const url = new URL(fetchUrl(mock.mock.calls.at(-1)![0]), 'http://npc.test'); expect(url.searchParams.get('page')).toBe('2');
    if (kind === 'decisions') expect(url.searchParams.get('value')).toBe('192.0.2.0/24');
    else { expect(url.searchParams.get('from')).toBe(new Date('2026-10-29T12:00').toISOString()); page.filters.controls.to.setValue('2026-10-28T12:00'); expect(page.filters.invalid).toBe(true); }
  });
  it('adds an allowlist entry with UTC expiry and encodes a CIDR delete as one component', async () => {
    const mock = securityFetch((_path, init) => init?.method === 'POST' ? Response.json({ value: '192.0.2.0/24', expiresAt: '2026-11-01T00:00:00Z', note: 'Office', createdAt: '2026-10-30T00:00:00Z' }) : init?.method === 'DELETE' ? new Response(null, { status: 204 }) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'allowlists'); const page = fixture.componentInstance;
    page.entryForm.setValue({ value: 'bad/999', expiresAt: '', note: '' }); expect(page.entryForm.invalid).toBe(true);
    page.entryForm.setValue({ value: '192.0.2.0/24', expiresAt: '2026-11-01T00:00', note: 'Office' }); await page.addEntry();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'POST')![1])).toMatchObject({ expiresAt: new Date('2026-11-01T00:00').toISOString(), note: 'Office' });
    const confirmation = await mountConfirm(); await answerConfirm(confirmation, page.removeEntry('10.0.0.0/8'));
    expect(mock.mock.calls.some(([url, init]) => fetchUrl(url).endsWith('/npc-private/entries/10.0.0.0%2F8') && init?.method === 'DELETE')).toBe(true);
  });
  it.each(['upgraded', 'unchanged', 'rolled_back', 'failed'] as const)('shows the hub %s result and escaped diagnostics', async outcome => {
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    const mock = securityFetch((_path, init) => init?.method === 'POST' ? Response.json({ outcome, changed: ['crowdsecurity/test-rule'], error: '<script>safe error</script>' }) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'hub'); await fixture.componentInstance.hubOperation('upgrade'); await fixture.componentInstance.hubOperation('update'); fixture.detectChanges(); const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain(`Hub result: ${outcome.replace('_', ' ')}`); expect(root.querySelector('pre')?.textContent).toBe('<script>safe error</script>'); expect(root.querySelector('script')).toBeNull(); expect(timeout).toHaveBeenCalledWith(130_000);
    expect(mock.mock.calls.filter(([, init]) => init?.method === 'POST').map(([url]) => fetchUrl(url))).toEqual(['/api/v1/security/hub/upgrade', '/api/v1/security/hub/update']);
  });
  it.each(['viewer', 'operator'] as const)('hides and guards security mutations for %s', async role => {
    const mock = securityFetch(); const fixture = await render(SecurityOperationsComponent, 'decisions', role); const page = fixture.componentInstance;
    await page.createDecision(); await page.unbanAddress(decisionFixture); await page.addEntry(); await page.removeEntry('10.0.0.0/8'); await page.hubOperation('update');
    const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).not.toContain('Add to blocklist'); expect(root.querySelector('tbody button')).toBeNull();
    expect(root.textContent).not.toContain('Unban address'); expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
    expect(root.querySelector('dialog')).toBeNull(); expect(root.querySelector('button[data-variant=primary]')).toBeNull();
  });
  it.each(['viewer', 'operator'] as const)('shows allowlist entries to %s without add or remove controls', async role => {
    securityFetch(); const fixture = await render(SecurityOperationsComponent, 'allowlists', role); const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain('10.0.0.0/8'); expect(root.textContent).toContain('Read only');
    expect(root.querySelector('tbody button')).toBeNull(); expect(root.querySelector('dialog')).toBeNull(); expect(root.textContent).not.toContain('Add entry');
  });
  it('opens Add to blocklist in a modal and asks before a dirty form is discarded', async () => {
    securityFetch(); const fixture = await render(SecurityOperationsComponent, 'decisions'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    const confirmation = await mountConfirm(); const dialog = root.querySelector('dialog')!;
    expect(dialog.open).toBe(false); page.decisionForm.patchValue({ value: 'stale' });
    root.querySelector<HTMLButtonElement>('.toolbar-actions button[data-variant=primary]')!.click(); fixture.detectChanges();
    expect(dialog.open).toBe(true); expect(page.decisionForm.getRawValue()).toEqual({ value: '', type: 'ban', duration: '4h', reason: '' });
    expect(dialog.querySelector('button[type=submit]')?.getAttribute('form')).toBe('decision-form');
    dialog.querySelector<HTMLButtonElement>('.presets button[aria-pressed=false]')!.click(); fixture.detectChanges();
    expect(page.decisionForm.controls.duration.value).toBe('1h'); expect(dialog.querySelector('.presets button[aria-pressed=true]')?.textContent).toBe('1h');
    await answerConfirm(confirmation, page.editor()!.requestClose(), false); expect(dialog.open).toBe(true);
    await answerConfirm(confirmation, page.editor()!.requestClose()); expect(dialog.open).toBe(false);
  });
  it('closes the allowlist entry modal after a completed save', async () => {
    securityFetch((_path, init) => init?.method === 'POST' ? Response.json({ value: '192.0.2.0/24', expiresAt: null, note: '', createdAt: '2026-10-30T00:00:00Z' }) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'allowlists'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    page.openEntry(); fixture.detectChanges(); const close = vi.spyOn(page.editor()!, 'close');
    expect(root.querySelector('dialog')?.hasAttribute('open')).toBe(true);
    page.entryForm.setValue({ value: '192.0.2.0/24', expiresAt: '', note: '' }); await page.addEntry(); fixture.detectChanges();
    expect(close).toHaveBeenCalled(); expect(root.textContent).toContain('Allowlist entry added.');
  });
});

describe('Settings mutations', () => {
  it('saves a paranoia level chosen on its card as a number and discards unsaved edits from the save bar', async () => {
    const mock = securityFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: settingsFixture, apply: applyFixture }) : undefined);
    const fixture = await render(SecuritySettingsComponent, 'waf'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('.save-bar .state')?.textContent).toBe('All changes are saved');
    const level = root.querySelectorAll<HTMLInputElement>('.choices.four input[type=radio]')[2]!; level.click(); fixture.detectChanges();
    expect(page.fields.paranoiaLevel.value).toBe(3); expect(root.querySelector('.save-bar .state')?.textContent).toBe('Unsaved changes');
    root.querySelector<HTMLButtonElement>('.save-bar button[data-variant=ghost]')!.click(); fixture.detectChanges();
    expect(page.fields.paranoiaLevel.value).toBe(settingsFixture.security.paranoiaLevel); expect(page.form.dirty).toBe(false);
    level.click(); await page.save();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toMatchObject({ security: { paranoiaLevel: 3 } });
  });
  it('keeps secrets write-only, omits blank keys, clears them after sending, and shows a committed rollback', async () => {
    const mock = securityFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: settingsFixture, apply: { generationId: 3, status: 'rolled_back', error: 'Reload failed' } }) : undefined);
    const fixture = await render(SecuritySettingsComponent, 'waf'); const page = fixture.componentInstance;
    expect(page.fields.captchaSecretKey.value).toBe(''); page.fields.captchaEnabled.setValue(true); page.fields.captcha.controls.siteKey.setValue('public-site-key'); page.fields.captchaSecretKey.setValue('private-secret'); page.fields.captcha.markAsDirty();
    await page.save(); fixture.detectChanges();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toEqual({ security: { captcha: { provider: 'turnstile', siteKey: 'public-site-key' }, captchaSecretKey: 'private-secret' } });
    expect(page.fields.captchaSecretKey.value).toBe(''); expect((fixture.nativeElement as HTMLElement).textContent).not.toContain('private-secret'); expect((fixture.nativeElement as HTMLElement).textContent).toContain('Reload failed');
    page.fields.captchaEnabled.markAsDirty(); await page.save(); expect(jsonBody(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH').at(-1)![1])).toEqual({ security: { captcha: null } });
    page.fields.clearCaptchaKey.setValue(true); page.fields.clearCaptchaKey.markAsDirty(); await page.save(); expect(jsonBody(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH').at(-1)![1])).toEqual({ security: { captcha: null, captchaSecretKey: null } });
  });
  it('validates WAF limits', async () => {
    securityFetch();
    const fixture = await render(SecuritySettingsComponent, 'waf'); const page = fixture.componentInstance;
    page.fields.appsecBodyLimitBytes.setValue(16777217); expect(page.form.invalid).toBe(true); page.fields.appsecBodyLimitBytes.setValue(1024); expect(page.form.invalid).toBe(false);
  });
  it('omits/preserves the blank console key', async () => {
    const mock = securityFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: settingsFixture, apply: applyFixture }) : undefined);
    const fixture = await render(SecuritySettingsComponent, 'crowdsec'); const page = fixture.componentInstance;
    page.fields.consoleEnrolKey.setValue('bad key'); expect(page.form.invalid).toBe(true);
    page.fields.consoleEnrolKey.setValue('secret-console-key'); await page.save(); expect(page.fields.consoleEnrolKey.value).toBe('');
    const body = jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1]); expect(body).toMatchObject({ security: { consoleEnrolKey: 'secret-console-key' } });
    await page.save(); expect(jsonBody(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH').at(-1)![1])).not.toHaveProperty('security.consoleEnrolKey');
  });
  it('validates trusted CIDRs without sending read-only metadata, then refreshes ranges', async () => {
    const mock = securityFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: settingsFixture, apply: applyFixture }) : init?.method === 'POST' ? Response.json({ item: proxiesFixture, apply: applyFixture }) : undefined);
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    const fixture = await render(SecuritySettingsComponent, 'visitor-ip'); const page = fixture.componentInstance;
    page.fields.trustedProxies.controls.manual.setValue('10.0.0.0/99'); expect(page.form.invalid).toBe(true);
    page.form.markAllAsTouched(); fixture.detectChanges(); expect((fixture.nativeElement as HTMLElement).querySelector('app-form-errors')?.textContent).toContain('Manual IPs / CIDRs');
    page.fields.trustedProxies.controls.manual.setValue('10.0.0.0/8\n10.0.0.0/8'); expect(page.form.invalid).toBe(true);
    page.fields.trustedProxies.setValue({ manual: '10.0.0.0/8\n2001:db8::/32', cloudflare: true }); page.fields.trustedProxies.markAsDirty(); await page.save();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toEqual({ security: { trustedProxies: { manual: ['10.0.0.0/8', '2001:db8::/32'], cloudflare: true } } });
    await page.update('trusted-proxies'); expect(mock.mock.calls.find(([, init]) => init?.method === 'POST')?.[1]?.body).toBeUndefined(); expect(timeout).toHaveBeenCalledWith(60_000);
  });
  it('sends only the edited panel of a category', async () => {
    const mock = securityFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: settingsFixture, apply: applyFixture }) : undefined);
    const fixture = await render(SecuritySettingsComponent, 'visitor-ip'); const root = fixture.nativeElement as HTMLElement;
    root.querySelector<HTMLInputElement>('#log-privacy input')!.click(); await fixture.componentInstance.save();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toEqual({ security: { privacyLogging: !settingsFixture.security.privacyLogging } });
  });
  it('saves GeoIP enabled only and shows the update apply envelope', async () => {
    const mock = securityFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: settingsFixture, apply: applyFixture }) : init?.method === 'POST' ? Response.json({ item: geoFixture, apply: { generationId: null, status: 'failed', error: 'Activation failed' } }) : undefined);
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    const fixture = await render(SecuritySettingsComponent, 'visitor-ip'); const page = fixture.componentInstance;
    page.fields.geoip.controls.enabled.setValue(true); page.fields.geoip.markAsDirty(); await page.save(); expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toEqual({ security: { geoip: { enabled: true } } });
    await page.update('geoip'); fixture.detectChanges(); expect((fixture.nativeElement as HTMLElement).textContent).toContain('Activation failed'); expect(timeout).toHaveBeenCalledWith(190_000);
  });
  it('filters admin TLS by kind, issuance and SAN coverage, and client CAs by kind', async () => {
    const ca: Certificate = { ...certificateFixture, id: 2, name: 'Client CA', kind: 'client_ca', provider: 'custom', domainNames: ['*.example.test'] };
    const certificates = [certificateFixture, ca, { ...certificateFixture, id: 3, status: 'pending' as const }, { ...certificateFixture, id: 4, domainNames: ['other.test'] }];
    const mock = securityFetch((path, init) => path.startsWith('/certificates') ? Response.json(pageOf(certificates)) : init?.method === 'PATCH' ? Response.json({ item: settingsFixture, apply: applyFixture }) : undefined);
    const fixture = await render(SecuritySettingsComponent, 'admin'); const page = fixture.componentInstance;
    page.fields.adminHost.patchValue({ enabled: true, domainName: 'admin.example.test', certificateId: 1, clientCaCertificateId: 2, allowCidrs: '192.0.2.0/24', http3: true }); page.fields.adminHost.markAsDirty(); fixture.detectChanges();
    expect(page.serverCertificates().map(item => item.id)).toEqual([1]); expect(page.clientCas().map(item => item.id)).toEqual([2]); expect(page.certificateWarning()).toBe('');
    await page.save(); expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toEqual({ security: { adminHost: { enabled: true, domainName: 'admin.example.test', certificateId: 1, clientCaCertificateId: 2, allowCidrs: ['192.0.2.0/24'], http3: true } } });
    page.fields.adminHost.patchValue({ domainName: 'admin.example.test', certificateId: 2 }); expect(page.certificateWarning()).toContain('server certificate'); expect(page.blockedByCertificate()).toBe(true);
    page.form.markAsPristine(); page.fields.passkeyLogin.markAsDirty(); expect(page.blockedByCertificate()).toBe(false);
  });
});

async function expand(fixture: { nativeElement: unknown; detectChanges(): void; whenStable(): Promise<unknown> }): Promise<void> {
  const toggle = (fixture.nativeElement as HTMLElement).querySelector<HTMLButtonElement>('tbody button[aria-expanded]')!;
  expect(toggle.getAttribute('aria-expanded')).toBe('false'); toggle.click(); await fixture.whenStable(); fixture.detectChanges();
  expect(toggle.getAttribute('aria-expanded')).toBe('true'); expect((fixture.nativeElement as HTMLElement).querySelector('tr.detail')).not.toBeNull();
}

describe('One-click alert exclusions', () => {
  it('opens and closes the AppSec detail row from its button', async () => {
    securityFetch(); const fixture = await render(SecurityOperationsComponent, 'alerts', 'operator'); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('tr.detail')).toBeNull(); expect(root.querySelector('tbody button[aria-expanded]')?.textContent).toBe('3 matched rules');
    await expand(fixture); expect(root.querySelector('tr.detail code')?.textContent).toBe('/<script>attack</script>'); expect(root.querySelector('script')).toBeNull();
    root.querySelector<HTMLButtonElement>('tbody button[aria-expanded]')!.click(); await fixture.whenStable(); fixture.detectChanges(); expect(root.querySelector('tr.detail')).toBeNull();
  });
  it('shows the matched host and preselects it for a one-click exclusion', async () => {
    const alert = { ...alertFixture, hostId: 1, hostName: 'proxy.example.test' };
    const mock = securityFetch((path, init) => path.startsWith('/security/alerts?') ? Response.json(alertPageOf([alert])) : init?.method === 'POST' ?
      Response.json({ item: { id: 2, proxyHostId: 1, kind: 'rule_id', value: '942100', note: '', createdAt: '2026-10-30T00:00:00Z' }, apply: applyFixture }) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'alerts', 'operator'); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('tbody tr td:nth-child(2)')?.textContent).toBe('proxy.example.test');
    await expand(fixture);
    expect(root.querySelector<HTMLSelectElement>('#alert-host-1')?.value).toBe('1');
    expect(root.textContent).not.toContain('Host unknown.');
    Array.from(root.querySelectorAll('button')).find(button => button.textContent === 'Exclude this rule for this host')!.click();
    await fixture.whenStable(); fixture.detectChanges();
    const call = mock.mock.calls.find(([, init]) => init?.method === 'POST')!;
    expect(fetchUrl(call[0])).toBe('/api/v1/proxy-hosts/1/waf-exclusions');
    expect(jsonBody(call[1])).toEqual({ kind: 'rule_id', value: '942100', note: '' });
    expect(root.textContent).toContain('Exclusion saved');
  });
  it('says when only the newest alerts are shown', async () => {
    securityFetch(path => path.startsWith('/security/alerts?') ? Response.json(alertPageOf([alertFixture], true)) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'alerts', 'viewer');
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Showing the newest 500 alerts only.');
    securityFetch(path => path.startsWith('/security/alerts?') ? Response.json(alertPageOf([alertFixture])) : undefined);
    await fixture.componentInstance.load(); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).not.toContain('Showing the newest 500 alerts only.');
  });
  it('preserves an explicit cleared or changed host instead of restoring the preselection', async () => {
    const alert = { ...alertFixture, hostId: 1, hostName: 'proxy.example.test' };
    securityFetch(path => path.startsWith('/security/alerts?') ? Response.json(alertPageOf([alert])) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'alerts', 'operator'); const page = fixture.componentInstance;
    page.hosts.update(hosts => [...hosts, { ...proxyFixture, id: 2, domainNames: ['second.test'] }]); fixture.detectChanges(); await expand(fixture);
    const select = (fixture.nativeElement as HTMLElement).querySelector<HTMLSelectElement>('#alert-host-1')!;
    select.value = ''; select.dispatchEvent(new Event('change')); await fixture.whenStable();
    expect(page.hostFor(alert)).toBeNull();
    await page.load(); expect(page.hostFor(alert)).toBeNull();
    select.value = '2'; select.dispatchEvent(new Event('change')); await fixture.whenStable();
    expect(page.hostFor(alert)).toBe(2);
  });
  it.each(['missing', 'uneditable'])('does not preselect or submit a %s host', async kind => {
    const alert = { ...alertFixture, hostId: 1, hostName: 'proxy.example.test' };
    const mock = securityFetch(path => path.startsWith('/security/alerts?') ? Response.json(alertPageOf([alert])) :
      path.startsWith('/proxy-hosts?') ? Response.json(pageOf(kind === 'missing' ? [] : [{ ...proxyFixture, ownerUserId: 2 }])) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'alerts', 'operator'); const page = fixture.componentInstance; await expand(fixture);
    expect(page.hostFor(alert)).toBeNull(); await page.excludeRule(alert, '942100');
    expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
    expect((fixture.nativeElement as HTMLElement).textContent).not.toContain('Exclude this rule for this host');
  });
  it('shows the host to viewers without offering mutations and escapes its label', async () => {
    const alert = { ...alertFixture, hostId: 1, hostName: '<img src=x onerror=alert(1)>' };
    const mock = securityFetch(path => path.startsWith('/security/alerts?') ? Response.json(alertPageOf([alert])) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'alerts', 'viewer'); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('tbody tr td:nth-child(2)')?.textContent).toBe(alert.hostName); await expand(fixture);
    expect(root.querySelector('img')).toBeNull(); expect(root.querySelector('#alert-host-1')).toBeNull(); expect(root.querySelector('tr.detail button')).toBeNull();
    await fixture.componentInstance.excludeRule(alert, '942100');
    expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
  });
  it('requires explicit host identity for relative URIs and posts a validated rule with one click', async () => {
    const mock = securityFetch((_path, init) => init?.method === 'POST' ? Response.json({ item: { id: 2, proxyHostId: 1, kind: 'rule_id', value: '942100', note: '', createdAt: '2026-10-30T00:00:00Z' }, apply: applyFixture }) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'alerts', 'operator'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('tbody tr td:nth-child(2)')?.textContent).toBe('Unknown'); await expand(fixture);
    expect(root.querySelector<HTMLSelectElement>('#alert-host-1')?.value).toBe('');
    expect(page.hostFor(alertFixture)).toBeNull(); await page.excludeRule(alertFixture, '942100'); expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
    page.selectHost(alertFixture, '1'); fixture.detectChanges();
    const button = Array.from(root.querySelectorAll('button')).find(button => button.textContent === 'Exclude this rule for this host')!; button.click(); await fixture.whenStable(); fixture.detectChanges();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'POST')![1])).toEqual({ kind: 'rule_id', value: '942100', note: '' }); expect(root.textContent).toContain('Exclusion saved'); expect(root.textContent).toContain('nginx: applied'); expect(root.querySelector('script')).toBeNull();
  });
  it('requires host selection even for absolute attacker-influenced URIs and ignores invalid rules', async () => {
    securityFetch(); const fixture = await render(SecurityOperationsComponent, 'alerts', 'operator'); const page = fixture.componentInstance;
    const alert = { ...alertFixture, appsec: { ...alertFixture.appsec!, uri: 'https://proxy.example.test/attack' } };
    expect(page.hostFor(alert)).toBeNull(); page.selectHost(alert, '1'); expect(page.hostFor(alert)).toBe(1); expect(page.rules('crowdsecurity/test-rule')?.kind).toBe('rule_name'); expect(page.rules('<script>bad</script>')).toBeNull();
    page.hosts.set([{ ...proxyFixture, ownerUserId: 2 }]); await page.excludeRule(alert, '942100'); expect(page.exclusion.apply()).toBeNull();
  });
  it('offers native CRS matches as rule_id exclusions and never the CRS control rules', async () => {
    securityFetch(); const fixture = await render(SecurityOperationsComponent, 'alerts', 'operator'); const page = fixture.componentInstance;
    expect(page.rules('native_rule:944150')).toEqual({ kind: 'rule_id', value: '944150', note: '' });
    for (const control of ['native_rule:949110', 'native_rule:901340', 'native_rule:980170', '959100', '900000']) expect(page.rules(control)).toBeNull();
    expect(page.rules('crowdsecurity/vpatch-CVE-2021-44228')?.kind).toBe('rule_name'); expect(page.rules('native_rule:abc')).toBeNull();
  });
});

describe('Parameter exclusions from alerts (W3)', () => {
  const created = (body: Record<string, unknown>) => Response.json({ item: { id: 9, proxyHostId: 1, createdAt: stamp, ...body }, apply: applyFixture });
  const posts = (mock: ReturnType<typeof securityFetch>) => mock.mock.calls.filter(([, init]) => init?.method === 'POST').map(([url, init]) => [fetchUrl(url), jsonBody(init)]);
  async function renderAlert(alert: typeof alertFixture, role: 'operator' | 'viewer' = 'operator') {
    const mock = securityFetch((path, init) => path.startsWith('/security/alerts?') ? Response.json(alertPageOf([alert])) : init?.method === 'POST' ? created(jsonBody(init) as Record<string, unknown>) : undefined);
    const fixture = await render(SecurityOperationsComponent, 'alerts', role); await expand(fixture);
    return { fixture, mock, root: fixture.nativeElement as HTMLElement, page: fixture.componentInstance };
  }
  const single = { ...alertFixture, hostId: 1, hostName: 'proxy.example.test', matchedTarget: 'ARGS:comment', appsec: { method: 'GET', uri: '/?comment=x', matchedRules: ['native_rule:941390', 'native_rule:901340', 'native_rule:949110', 'native_rule:980170'] } };
  const several = { ...single, matchedTarget: 'REQUEST_COOKIES:session_id', appsec: { ...single.appsec, matchedRules: ['native_rule:941100', 'native_rule:941110', 'native_rule:941390', 'native_rule:949110'] } };
  it('prefills the matched parameter for the only matched CRS rule and posts it with one click', async () => {
    const { fixture, mock, root } = await renderAlert(single);
    expect(root.querySelector('.target-exclude code')?.textContent).toBe('ARGS:comment');
    const scope = root.querySelector<HTMLSelectElement>('#alert-target-scope-1')!;
    expect([...scope.options].map(option => option.textContent)).toEqual(['For all OWASP CRS rules', 'For rule 941390 only']);
    expect(scope.value).toBe('941390');
    Array.from(root.querySelectorAll('button')).find(button => button.textContent === 'Exclude this parameter')!.click(); await fixture.whenStable(); fixture.detectChanges();
    expect(posts(mock)).toEqual([['/api/v1/proxy-hosts/1/waf-exclusions', { kind: 'target', ruleId: '941390', target: 'ARGS:comment', note: '' }]]);
    expect(root.querySelector('.target-exclude .saved')?.textContent).toContain('Exclusion saved');
  });
  it('defaults to all CRS rules when several matched, explains why, and lets the operator pick one rule', async () => {
    const { fixture, mock, root, page } = await renderAlert(several);
    expect(page.targetScope(several)).toBe(''); expect(root.querySelector('.target-exclude .hint')?.textContent).toContain('matched 3 CRS rules');
    await page.excludeTarget(several);
    const scope = root.querySelector<HTMLSelectElement>('#alert-target-scope-1')!; scope.value = '941110'; scope.dispatchEvent(new Event('change')); fixture.detectChanges();
    await page.excludeTarget(several); await page.excludeTarget(several);
    expect(posts(mock).map(([, body]) => body)).toEqual([
      { kind: 'target', ruleId: null, target: 'REQUEST_COOKIES:session_id', note: '' },
      { kind: 'target', ruleId: '941110', target: 'REQUEST_COOKIES:session_id', note: '' },
    ]);
  });
  it('shows the matched parameter to viewers without an action, and offers nothing without a host or a valid target', async () => {
    const viewer = await renderAlert(single, 'viewer');
    expect(viewer.root.querySelector('.target-exclude code')?.textContent).toBe('ARGS:comment'); expect(viewer.root.querySelector('.target-exclude button, .target-exclude select')).toBeNull();
    await viewer.page.excludeTarget(single); expect(posts(viewer.mock)).toEqual([]);
    TestBed.resetTestingModule();
    const unknown = await renderAlert({ ...single, hostId: null, hostName: null });
    expect(unknown.root.querySelector('.target-exclude select')).toBeNull(); await unknown.page.excludeTarget({ ...single, hostId: null });
    expect(posts(unknown.mock)).toEqual([]);
    expect(unknown.page.nativeRules(['native_rule:949110', 'crowdsecurity/x', '941390', 'native_rule:941390'])).toEqual(['941390']);
  });
});

describe('Host editor WAF exclusions tab', () => {
  const exclusion = { id: 3, proxyHostId: 1, kind: 'rule_name' as const, value: 'crowdsecurity/test-rule', note: '<b>note</b>', createdAt: stamp };
  async function mount(editable: boolean) {
    securityFetch(path => path === '/proxy-hosts/1/waf-exclusions' ? Response.json([exclusion]) : undefined);
    await TestBed.configureTestingModule({ imports: [WafExclusionsComponent], providers: [provideRouter([])] }).compileComponents();
    TestBed.inject(SessionStore).set(sessionFixture);
    const fixture = TestBed.createComponent(WafExclusionsComponent); fixture.componentRef.setInput('hostId', 1); fixture.componentRef.setInput('editable', editable);
    fixture.detectChanges(); await fixture.whenStable(); await vi.waitFor(() => expect(fixture.componentInstance.items()).toHaveLength(1)); fixture.detectChanges(); return fixture;
  }
  it('lists exclusions in a table with an icon delete and an inline add form, without a nested modal', async () => {
    const fixture = await mount(true); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelectorAll('tbody tr')).toHaveLength(1); expect(root.querySelector('tbody code')?.textContent).toBe('crowdsecurity/test-rule');
    expect(root.querySelector('tbody b')).toBeNull(); expect(root.textContent).toContain('<b>note</b>');
    expect(root.querySelector('tbody button')?.getAttribute('aria-label')).toBe('Delete exclusion crowdsecurity/test-rule');
    expect(root.querySelector('form.add')).not.toBeNull(); expect(root.querySelector('dialog, app-dialog')).toBeNull();
    const kind = root.querySelector<HTMLSelectElement>('#exclusion-kind')!; kind.value = 'rule_name'; kind.dispatchEvent(new Event('change')); fixture.detectChanges();
    expect(root.querySelector('#rule-search')).not.toBeNull(); expect(root.querySelector('select#exclusion-value')).not.toBeNull();
  });
  it('adds a parameter exclusion validated with the shared target grammar, for all CRS rules or one rule', async () => {
    const fixture = await mount(true); const root = fixture.nativeElement as HTMLElement; const page = fixture.componentInstance;
    const mock = securityFetch((path, init) => init?.method === 'POST' ? Response.json({ item: { id: 4, proxyHostId: 1, createdAt: stamp, ...(jsonBody(init) as object) }, apply: applyFixture }) : path === '/proxy-hosts/1/waf-exclusions' ? Response.json([exclusion]) : undefined);
    const kind = root.querySelector<HTMLSelectElement>('#exclusion-kind')!; kind.value = 'target'; kind.dispatchEvent(new Event('change')); fixture.detectChanges();
    expect(root.querySelector('form.add.target')).not.toBeNull(); expect(root.querySelector('#exclusion-value')).toBeNull();
    expect([...root.querySelectorAll<HTMLOptionElement>('#exclusion-collection option')].map(option => option.value)).toEqual(['ARGS', 'ARGS_NAMES', 'REQUEST_COOKIES', 'REQUEST_COOKIES_NAMES', 'REQUEST_HEADERS']);
    expect(root.textContent).toContain('virtual patches for known CVEs still check it');
    for (const name of ['bad name', 'a*', '', 'x'.repeat(129), 'a;b']) { page.form.patchValue({ name }); expect(page.form.invalid, name).toBe(true); }
    page.form.patchValue({ name: 'comment', ruleId: '0941' }); expect(page.form.invalid).toBe(true);
    page.form.patchValue({ name: 'bad name', ruleId: '' }); await page.add(); fixture.detectChanges();
    expect(mock.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false); expect(root.querySelector('.field.name .error')?.textContent).toContain('1–128 letters');
    page.form.patchValue({ collection: 'REQUEST_COOKIES', name: 'session_id', note: 'Opaque token' }); await page.add(); fixture.detectChanges();
    page.form.patchValue({ collection: 'ARGS', name: 'comment', ruleId: '941390' }); await page.add(); fixture.detectChanges();
    expect(mock.mock.calls.filter(([, init]) => init?.method === 'POST').map(([, init]) => jsonBody(init))).toEqual([
      { kind: 'target', ruleId: null, target: 'REQUEST_COOKIES:session_id', note: 'Opaque token' },
      { kind: 'target', ruleId: '941390', target: 'ARGS:comment', note: '' },
    ]);
    expect(page.form.controls.kind.value).toBe('target');
    const rows = [...root.querySelectorAll('tbody tr')].slice(1);
    expect(rows.map(item => [item.querySelector('app-badge')?.textContent, item.querySelector('td.target code')?.textContent, item.querySelector('td.target small')?.textContent])).toEqual([
      ['Parameter', 'REQUEST_COOKIES:session_id', 'All CRS rules'], ['Parameter', 'ARGS:comment', 'Rule 941390 only'],
    ]);
    expect(rows[1]?.querySelector('button')?.getAttribute('aria-label')).toBe('Delete exclusion ARGS:comment (941390)');
  });
  it('shows exclusions read-only when the host is not editable', async () => {
    const fixture = await mount(false); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelectorAll('tbody tr')).toHaveLength(1); expect(root.querySelector('form')).toBeNull(); expect(root.querySelector('tbody button')).toBeNull();
    expect(root.textContent).not.toContain('Add exclusion');
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
