import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { routes } from '../app.routes';
import { SessionStore } from '../core/api/session.store';
import { settingsFixture } from '../hosts/testing';
import { notificationPages, notificationsRoutes } from '../notifications/notifications.routes';
import { navigationFor } from '../shell/navigation';
import { mountConfirm } from '../ui/confirm/confirm.testing';
import { UpdatePolicyComponent } from './policy';
import { UpdatesComponent } from './updates';
import { updatesPages, updatesRoutes } from './updates.routes';
import { advisoryFixture, applyFixture, checkFixture, fetchPath, inventoryFixture, jsonBody, p3Fetch, releaseFixture, renderP3, sourcesFixture } from './testing';

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
describe('P3 routes and Updates reads', () => {
  it('puts viewer-readable lazy destinations immediately after Security', () => {
    for (const role of ['admin', 'operator', 'viewer'] as const) {
      const entries = navigationFor(role), index = entries.findIndex(entry => entry.path === '/security');
      expect(entries.slice(index + 1, index + 3).map(entry => [entry.label, entry.minimum])).toEqual([['Updates', 'viewer'], ['Notifications', 'viewer']]);
    }
    expect(routes.find(route => route.path === '')?.children?.filter(route => ['updates', 'notifications'].includes(route.path!)).every(route => route.loadChildren && !route.canActivate)).toBe(true);
    expect(updatesRoutes[0]?.children?.slice(1).map(route => route.path)).toEqual(updatesPages.map(page => page[0]));
    expect(notificationsRoutes[0]?.children?.slice(1).map(route => route.path)).toEqual(notificationPages.map(page => page[0]));
  });
  it.each(['inventory', 'releases', 'advisories', 'sources'])('renders %s without console errors', async page => {
    const errors = vi.spyOn(console, 'error'); p3Fetch(); const fixture = await renderP3(UpdatesComponent, page); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('app-data-table table')).not.toBeNull(); expect(root.querySelector('[role="alert"]')).toBeNull(); expect(errors).not.toHaveBeenCalled();
    expect(root.querySelector('script')).toBeNull(); expect(root.querySelector('[style]')).toBeNull();
    expect(root.querySelector('app-page-header h1')?.textContent).toBe('Updates');
    expect(Array.from(root.querySelectorAll('nav.tabs a'), link => link.getAttribute('href'))).toEqual(updatesPages.map(([path]) => `/updates/${path}`));
  });
  it('filters inventory locally and shows versions, severity counts and source state', async () => {
    const mock = p3Fetch(); const fixture = await renderP3(UpdatesComponent); const page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain('high 2'); expect(root.textContent).toContain('1.30.6'); expect(root.textContent).toContain('newer'); expect(root.textContent).toContain('stale');
    page.filter.set('NGINX'); fixture.detectChanges(); expect(page.rows()).toHaveLength(1); expect(root.querySelector('tbody')?.textContent).not.toContain('geoip'); expect(mock).toHaveBeenCalledTimes(1);
  });
  it('summarises the inventory in tiles and filters by kind and by updates or open advisories', async () => {
    const mock = p3Fetch(); const fixture = await renderP3(UpdatesComponent); const page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(Array.from(root.querySelectorAll('.stats .stat .value'), value => value.textContent)).toEqual(['2', '1', '1', '2', '3', '0']);
    expect(root.querySelector('.stats .kinds')?.textContent).toBe('image 1data 1');
    page.filterInventory('', 'updates'); fixture.detectChanges(); expect(page.rows().map(item => item.component)).toEqual(['nginx']);
    page.filterInventory('', 'advisories'); fixture.detectChanges(); expect(page.rows().map(item => item.component)).toEqual(['nginx']);
    page.filterInventory('data', 'all'); fixture.detectChanges(); expect(page.rows().map(item => item.component)).toEqual(['geoip']);
    expect(root.querySelector('tbody')?.textContent).toContain('None'); expect(root.querySelector('tbody .status.warning')?.textContent).toBe('stale');
    expect(mock).toHaveBeenCalledTimes(1);
  });
  it('pages a long inventory locally, 50 rows at a time', async () => {
    const items = Array.from({ length: 120 }, (_, i) => ({ ...inventoryFixture.items[1]!, component: `hub.item-${i}`, label: `item ${i}` }));
    p3Fetch(path => path === '/updates/inventory' ? Response.json({ ...inventoryFixture, items }) : undefined);
    const fixture = await renderP3(UpdatesComponent), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(root.querySelectorAll('tbody tr')).toHaveLength(50); expect(root.querySelector('app-pagination')).not.toBeNull();
    page.inventoryPage.set(3); fixture.detectChanges(); expect(root.querySelectorAll('tbody tr')).toHaveLength(20); expect(root.querySelector('tbody td')?.textContent).toBe('item 100');
    page.search('item 1'); fixture.detectChanges(); expect(page.inventoryPage()).toBe(1); expect(page.rows()).toHaveLength(31);
  });
  it('renders npm and hub labels with slug tooltips and filters by either label or slug', async () => {
    const npm = { ...inventoryFixture.items[0]!, component: 'npm.-hexagon-base64.e7595bbfc8b4', label: '@hexagon/base64' };
    const hub = { ...inventoryFixture.items[0]!, component: 'hub.appsec-rules-example.666c0ac6aaaf', label: 'appsec-rules/crowdsecurity/example' };
    const text = { ...inventoryFixture.items[0]!, component: 'display-text', label: '<script>display text</script>' };
    const mock = p3Fetch(path => path === '/updates/inventory' ? Response.json({ ...inventoryFixture, items: [npm, hub, text, inventoryFixture.items[0]!] }) : undefined);
    const fixture = await renderP3(UpdatesComponent), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    const names = root.querySelectorAll('tbody tr td:first-child');
    expect(names[0]?.textContent).toBe(npm.label); expect(names[0]?.getAttribute('title')).toBe(npm.component);
    expect(names[1]?.textContent).toBe(hub.label); expect(names[1]?.getAttribute('title')).toBe(hub.component);
    expect(names[2]?.textContent).toBe(text.label); expect(root.querySelector('script')).toBeNull(); expect(names[3]?.hasAttribute('title')).toBe(false);
    const search = root.querySelector<HTMLInputElement>('#inventory-filter')!;
    for (const query of [npm.label.toUpperCase(), npm.component.toUpperCase(), hub.label.toUpperCase(), hub.component.toUpperCase()]) {
      search.value = query; search.dispatchEvent(new Event('input')); fixture.detectChanges();
      expect(page.rows()).toHaveLength(1); expect(root.querySelector('tbody tr td')?.textContent).toBe(query.startsWith('NPM.') || query.startsWith('@') ? npm.label : hub.label);
    }
    expect(mock).toHaveBeenCalledTimes(1);
  });
  it('shows newer only from the API boolean, including equal versions with different tag prefixes', async () => {
    const equal = [
      { component: 'pcre2', version: 'pcre2-10.49', latestVersion: '10.49' },
      { component: 'zlib', version: 'v1.3.2', latestVersion: '1.3.2' },
      { component: 'luajit', version: 'v2.1-20261023', latestVersion: '2.1-20261023' },
    ].map(item => ({ ...inventoryFixture.items[0]!, ...item, label: item.component, newer: false }));
    p3Fetch(path => path === '/updates/inventory' ? Response.json({ ...inventoryFixture, items: [...equal, inventoryFixture.items[0]!] }) : undefined);
    const fixture = await renderP3(UpdatesComponent), root = fixture.nativeElement as HTMLElement;
    const rows = Array.from(root.querySelectorAll('tbody tr'));
    expect(rows).toHaveLength(4);
    for (const row of rows.slice(0, 3)) expect(row.textContent).not.toContain('newer');
    expect(rows[3]?.textContent).toContain('newer');
    expect(Array.from(root.querySelectorAll('tbody app-badge')).filter(badge => badge.textContent === 'newer')).toHaveLength(1);
  });
  it('omits newerOnly for all releases and paginates with exact query keys', async () => {
    const mock = p3Fetch((path, init) => init?.method === 'GET' && path.startsWith('/updates/releases?') ? Response.json({ items: [releaseFixture], page: new URL(path, 'http://npc.test').searchParams.get('page') === '2' ? 2 : 1, perPage: 50, total: 51 }) : undefined);
    const fixture = await renderP3(UpdatesComponent, 'releases'), page = fixture.componentInstance;
    expect(fetchPath(mock.mock.calls[0]![0])).toBe('/api/v1/updates/releases?page=1&perPage=50&newerOnly=true');
    page.filterReleases(false); await fixture.whenStable(); page.paginate(2); await fixture.whenStable();
    expect(fetchPath(mock.mock.calls.at(-1)![0])).toBe('/api/v1/updates/releases?page=2&perPage=50');
  });
  it('sends exact advisory filters and resets pagination', async () => {
    const mock = p3Fetch(); const fixture = await renderP3(UpdatesComponent, 'advisories'), page = fixture.componentInstance;
    expect(fetchPath(mock.mock.calls[0]![0])).toBe('/api/v1/updates/advisories?page=1&perPage=50&status=open');
    page.currentPage.set(3); page.filterAdvisories('high', 'ignored'); await fixture.whenStable();
    expect(fetchPath(mock.mock.calls.at(-1)![0])).toBe('/api/v1/updates/advisories?page=1&perPage=50&severity=high&status=ignored');
  });
  it('filters not affected advisories and renders a neutral label and operator note without mutation controls', async () => {
    const mock = p3Fetch((path, init) => init?.method === 'GET' && path.startsWith('/updates/advisories?') ? Response.json({
      items: [{ ...advisoryFixture, status: 'not_affected', note: 'Verified shipped snapshot' }], page: 1, perPage: 50, total: 1,
    }) : undefined);
    const fixture = await renderP3(UpdatesComponent, 'advisories'), root = fixture.nativeElement as HTMLElement;
    const select = root.querySelector<HTMLSelectElement>('#advisory-status')!;
    expect(select.querySelector('option[value="not_affected"]')?.textContent).toBe('Not affected');
    expect(select.querySelector('option[value="fixed_in_image"]')?.textContent).toBe('Fixed in image');
    expect(select.querySelector('option[value="open"]')?.textContent).toBe('Open');
    select.value = 'not_affected'; select.dispatchEvent(new Event('change')); await fixture.whenStable(); fixture.detectChanges();
    expect(fetchPath(mock.mock.calls.at(-1)![0])).toBe('/api/v1/updates/advisories?page=1&perPage=50&status=not_affected');
    expect(root.querySelector('tbody app-badge[data-tone="neutral"]')?.textContent).toBe('Not affected');
    expect(root.querySelector('tbody')?.textContent).toContain('Verified shipped snapshot');
    expect(Array.from(root.querySelectorAll('tbody button'), button => button.getAttribute('aria-label'))).toEqual(['Details for CVE-2026-12345']);
  });
  it.each(['viewer', 'operator'] as const)('hides mutation controls and guards all handlers for %s', async role => {
    const mock = p3Fetch(); const fixture = await renderP3(UpdatesComponent, 'advisories', role), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain('Read only');
    expect(Array.from(root.querySelectorAll('tbody button'), button => button.getAttribute('aria-label'))).toEqual(['Details for CVE-2026-12345']);
    page.showDetails(advisoryFixture); fixture.detectChanges();
    expect(root.querySelector('#advisory-detail-title')?.textContent).toBe('CVE-2026-12345'); expect(root.textContent).not.toContain('Ignore…');
    page.openIgnore(advisoryFixture); page.selected.set(advisoryFixture); await page.ignore(); await page.unignore(advisoryFixture); await page.check();
    expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
  });
  it.each(['admin', 'viewer'] as const)('shows source checks only to administrators (%s)', async role => {
    p3Fetch(); const fixture = await renderP3(UpdatesComponent, 'sources', role), root = fixture.nativeElement as HTMLElement;
    const checks = Array.from(root.querySelectorAll('button')).filter(button => /Check/.test(`${button.textContent} ${button.getAttribute('aria-label') ?? ''}`));
    expect(checks.map(button => button.textContent?.trim() || button.getAttribute('aria-label'))).toEqual(role === 'admin' ? ['Check all sources', 'Check nginx-releases now'] : []);
    expect(Array.from(root.querySelectorAll('.stats .value'), value => value.textContent)).toEqual(['1', '0', expect.any(String), expect.any(String)]);
  });
});

describe('Advisory actions and source checks', () => {
  it('shows the full advisory in a detail modal with escaped text and an ignore shortcut for administrators', async () => {
    p3Fetch(); const fixture = await renderP3(UpdatesComponent, 'advisories'), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement; await mountConfirm();
    root.querySelector<HTMLButtonElement>('tbody button[aria-label="Details for CVE-2026-12345"]')!.click(); fixture.detectChanges();
    const dialogs = root.querySelectorAll('dialog'); expect(dialogs[0]?.open).toBe(false); expect(dialogs[1]?.open).toBe(true);
    expect(dialogs[1]?.textContent).toContain(advisoryFixture.summary); expect(dialogs[1]?.textContent).toContain('< 1.30.7'); expect(dialogs[1]?.textContent).toContain('CVSS 8.1');
    expect(root.querySelector('script')).toBeNull(); expect(dialogs[1]?.querySelector('a[href="https://nginx.org/en/security_advisories.html"][rel="noopener noreferrer"]')).not.toBeNull();
    Array.from(dialogs[1]!.querySelectorAll('button')).find(button => button.textContent?.includes('Ignore…'))!.click(); fixture.detectChanges();
    expect(dialogs[1]?.open).toBe(false); expect(dialogs[0]?.open).toBe(true); expect(page.selected()?.id).toBe(advisoryFixture.id);
  });
  it('submits the ignore dialog as exact camelCase status, UTC date and note', async () => {
    const mock = p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ ...advisoryFixture, status: 'ignored', ignoredUntil: '2026-11-01T00:00:00.000Z', note: 'Maintenance window' }) : undefined);
    const fixture = await renderP3(UpdatesComponent, 'advisories'), page = fixture.componentInstance; await mountConfirm(); page.openIgnore(advisoryFixture); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('dialog')?.open).toBe(true);
    page.ignoreForm.setValue({ until: '2026-11-01T08:00', note: 'Maintenance window' }); await page.ignore();
    const call = mock.mock.calls.find(([, init]) => init?.method === 'PATCH')!;
    expect(fetchPath(call[0])).toBe('/api/v1/updates/advisories/CVE-2026-12345');
    expect(jsonBody(call[1])).toEqual({ status: 'ignored', ignoredUntil: new Date('2026-11-01T08:00').toISOString(), note: 'Maintenance window' });
    expect(new Headers(call[1]?.headers).get('X-CSRF-Token')).toBe('csrf-test-token');
    expect((fixture.nativeElement as HTMLElement).querySelector('dialog')?.open).toBe(false);
  });
  it('allows a permanent ignore with no note and clears the until value on un-ignore', async () => {
    const mock = p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ ...advisoryFixture, ...(jsonBody(init) as object) }) : undefined);
    const fixture = await renderP3(UpdatesComponent, 'advisories'), page = fixture.componentInstance; await mountConfirm(); page.openIgnore(advisoryFixture); await page.ignore(); await page.unignore({ ...advisoryFixture, status: 'ignored' });
    const calls = mock.mock.calls.filter(([, init]) => init?.method === 'PATCH');
    expect(jsonBody(calls[0]![1])).toEqual({ status: 'ignored', ignoredUntil: null, note: '' }); expect(jsonBody(calls[1]![1])).toEqual({ status: 'open', ignoredUntil: null });
  });
  it('rejects invalid ignore dates and preserves server validation errors in the open dialog', async () => {
    const mock = p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ error: { code: 'validation', message: 'Advisory could not be changed' } }, { status: 422 }) : undefined);
    const fixture = await renderP3(UpdatesComponent, 'advisories'), page = fixture.componentInstance; await mountConfirm(); page.openIgnore(advisoryFixture);
    page.ignoreForm.controls.until.setValue('not-a-date'); await page.ignore(); expect(mock.mock.calls.some(([, init]) => init?.method === 'PATCH')).toBe(false);
    page.ignoreForm.controls.until.reset(); await page.ignore(); expect(page.mutation.error()).toContain('Advisory could not be changed'); expect((fixture.nativeElement as HTMLElement).querySelector('dialog')?.open).toBe(true);
  });
  it('checks one source and all sources with a 130 second deadline and renders failed result rows', async () => {
    const mock = p3Fetch((path, init) => path === '/updates/check' && init?.method === 'POST' ? Response.json(checkFixture) : undefined), timeout = vi.spyOn(AbortSignal, 'timeout');
    const fixture = await renderP3(UpdatesComponent, 'sources'), page = fixture.componentInstance; await page.check('nginx-releases'); fixture.detectChanges();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'POST')![1])).toEqual({ source: 'nginx-releases' }); expect(timeout).toHaveBeenCalledWith(130_000);
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Source unavailable <script>escaped</script>'); expect((fixture.nativeElement as HTMLElement).querySelector('script')).toBeNull();
    await page.check(); expect(jsonBody(mock.mock.calls.filter(([, init]) => init?.method === 'POST').at(-1)![1])).toEqual({});
  });
  it('shows 409 as an in-progress notice and prevents a known concurrent check', async () => {
    const mock = p3Fetch((path, init) => path === '/updates/check' && init?.method === 'POST' ? Response.json({ error: { code: 'conflict', message: 'Check already running' } }, { status: 409 }) : undefined);
    const fixture = await renderP3(UpdatesComponent, 'sources'), page = fixture.componentInstance; await page.check(); fixture.detectChanges();
    expect(page.mutation.error()).toBe(''); expect((fixture.nativeElement as HTMLElement).querySelector('[role="status"]')?.textContent).toContain('already running');
    page.sources.set({ ...sourcesFixture, running: true }); await page.check(); expect(mock.mock.calls.filter(([, init]) => init?.method === 'POST')).toHaveLength(1);
  });
});

describe('Update policy', () => {
  it('sends only changed scalar fields and complete changed autoApply flags', async () => {
    const errors = vi.spyOn(console, 'error');
    const mock = p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: { ...settingsFixture, updates: { ...settingsFixture.updates, checkEveryHours: 12 } }, apply: applyFixture }) : undefined);
    const fixture = await renderP3(UpdatePolicyComponent), page = fixture.componentInstance;
    expect(errors).not.toHaveBeenCalled();
    page.fields.checkEveryHours.setValue(12); await page.save(); expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toEqual({ updates: { checkEveryHours: 12 } });
    await page.save(); expect(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH')).toHaveLength(1);
    page.fields.autoApply.controls.geoip.setValue(false); await page.save(); expect(jsonBody(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH').at(-1)![1])).toEqual({ updates: { autoApply: { hubRules: true, geoip: false, cloudflare: true, ipsRules: true } } });
  });
  it('keeps presence flags out of patches, never prefills secrets, and supports explicit clearing', async () => {
    const stored = { ...settingsFixture, updates: { ...settingsFixture.updates, githubToken: true, nvdApiKey: true } };
    const mock = p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: stored, apply: applyFixture }) : Response.json(stored));
    const fixture = await renderP3(UpdatePolicyComponent), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(Array.from(root.querySelectorAll('.credential-head app-badge'), badge => badge.textContent)).toEqual(['Stored', 'Stored']); expect(Array.from(root.querySelectorAll<HTMLInputElement>('input[type=password]')).every(input => input.value === '')).toBe(true);
    page.fields.githubTokenValue.setValue('synthetic-github-token-1234'); page.fields.nvdApiKeyValue.setValue('synthetic-nvd-api-key-1234'); await page.save(); fixture.detectChanges();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toEqual({ updates: { githubTokenValue: 'synthetic-github-token-1234', nvdApiKeyValue: 'synthetic-nvd-api-key-1234' } });
    expect(page.fields.githubTokenValue.value).toBe(''); expect(page.fields.nvdApiKeyValue.value).toBe(''); expect(root.textContent).not.toContain('synthetic-github');
    page.fields.clearGithub.setValue(true); page.fields.clearNvd.setValue(true); await page.save(); expect(jsonBody(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH').at(-1)![1])).toEqual({ updates: { githubTokenValue: null, nvdApiKeyValue: null } });
  });
  it('validates bounds, key lengths and manifest URL; blanks can clear the manifest', async () => {
    const mock = p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: settingsFixture, apply: applyFixture }) : Response.json({ ...settingsFixture, updates: { ...settingsFixture.updates, manifestUrl: 'https://updates.example.com/manifest.json' } }));
    const fixture = await renderP3(UpdatePolicyComponent), page = fixture.componentInstance;
    page.fields.checkEveryHours.setValue(25); expect(page.form.invalid).toBe(true); page.fields.checkEveryHours.setValue(6);
    page.fields.hubHour.setValue(24); expect(page.form.invalid).toBe(true); page.fields.hubHour.setValue(4);
    page.fields.githubTokenValue.setValue('short'); expect(page.form.invalid).toBe(true); page.fields.githubTokenValue.reset();
    page.fields.manifestUrl.setValue('https://127.0.0.1/manifest'); expect(page.form.invalid).toBe(true); page.fields.manifestUrl.setValue(''); await page.save();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toEqual({ updates: { manifestUrl: null } });
  });
  it('discards unsaved edits and typed secrets from the save bar without a request', async () => {
    const mock = p3Fetch(); const fixture = await renderP3(UpdatePolicyComponent), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('.save-bar .state')?.textContent).toBe('No unsaved changes');
    page.fields.checkEveryHours.setValue(12); page.fields.githubTokenValue.setValue('synthetic-github-token-1234'); fixture.detectChanges();
    expect(root.querySelector('.save-bar .state')?.textContent).toBe('Unsaved changes');
    Array.from(root.querySelectorAll<HTMLButtonElement>('.save-bar button')).find(button => button.textContent === 'Discard')!.click(); fixture.detectChanges();
    expect(page.fields.checkEveryHours.value).toBe(6); expect(page.fields.githubTokenValue.value).toBe(''); expect(page.hasChanges()).toBe(false);
    expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
  });
  it('erases submitted secrets after failure without losing ordinary edits', async () => {
    p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ error: { code: 'internal', message: 'Save failed' } }, { status: 500 }) : undefined);
    const fixture = await renderP3(UpdatePolicyComponent), page = fixture.componentInstance; page.fields.githubTokenValue.setValue('synthetic-github-token-1234'); page.fields.checkEveryHours.setValue(12); await page.save();
    expect(page.fields.githubTokenValue.value).toBe(''); expect(page.fields.checkEveryHours.value).toBe(12); expect(page.state.error()).toContain('Save failed');
  });
  it.each(['viewer', 'operator'] as const)('renders disabled policy with no mutation controls for %s', async role => {
    const mock = p3Fetch(); const fixture = await renderP3(UpdatePolicyComponent, 'policy', role), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(page.form.disabled).toBe(true); expect(root.querySelector('input[type=password]')).toBeNull(); expect(root.querySelector('button[type=submit]')).toBeNull(); page.fields.checkEveryHours.setValue(12); await page.save();
    expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true); expect(TestBed.inject(SessionStore).role()).toBe(role);
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
