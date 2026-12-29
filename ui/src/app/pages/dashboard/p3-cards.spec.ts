import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { NginxStatus } from '@npc/shared';
import { statusFixture } from '../../security/testing';
import { inventoryFixture, p3Fetch, renderP3 } from '../../updates/testing';
import { DashboardComponent, daysLeft, hourlyRequests } from './dashboard';
import { metricsFixture } from '../../metrics/testing';
import { certificateFixture, pageOf } from '../../hosts/testing';
import { NotificationsCardComponent } from './notifications-card';
import { UpdatesCardComponent } from './updates-card';

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
const nginxFixture: NginxStatus = { running: true, pid: 42, restarts: 0, currentGeneration: 1, lastApply: { generationId: 1, status: 'applied', nginxTestOutput: 'nginx: configuration file /etc/nginx/nginx.conf test is successful' }, drift: { detected: false, files: [] } };
function dashboardFetch(overrides: (path: string) => Response | undefined = () => undefined, paths: string[] = []) {
  return p3Fetch(path => {
    paths.push(path);
    return overrides(path) ?? (path.startsWith('/metrics?') ? Response.json(metricsFixture()) : path === '/healthz' ? Response.json({ status: 'ok', version: 'fixture', uptimeSeconds: 93_784, inventory: { nginx: '1.30.6', openssl: '3.5.4', bun: '1.4.4' } })
      : path === '/nginx/status' ? Response.json(nginxFixture) : path === '/security/status' ? Response.json(statusFixture) : undefined);
  });
}
const text = (root: HTMLElement, selector: string) => root.querySelector(selector)?.textContent ?? '';

describe('dashboard', () => {
  it('renders the stat tiles and every card from schema-shaped fixtures, with buttons as the way onward', async () => {
    const errors = vi.spyOn(console, 'error'), paths: string[] = [];
    const inDays = (days: number) => new Date(Date.now() + days * 86_400_000 - 60_000).toISOString();
    dashboardFetch(path => path.startsWith('/certificates?') ? Response.json(pageOf([{ ...certificateFixture, notAfter: inDays(90) }, { ...certificateFixture, id: 2, notAfter: inDays(10) }])) : undefined, paths);
    const fixture = await renderP3(DashboardComponent), root = fixture.nativeElement as HTMLElement;
    expect(paths).toContain('/metrics?range=24h'); expect(paths).toContain('/security/status');
    const tiles = [...root.querySelectorAll<HTMLAnchorElement>('a.tile')];
    expect(tiles.map(tile => tile.getAttribute('href'))).toEqual(['/metrics', '/metrics', '/metrics', '/hosts/proxy', '/certificates', '/blocklist']);
    expect(tiles.map(tile => tile.querySelector('.tile-value')?.textContent?.trim())).toEqual(['50', '6', '2', '1', '1', '1']);
    expect(tiles[4]!.classList).toContain('warning'); expect(tiles[4]!.textContent).toContain('Next expiry in 10 days');
    expect(tiles[0]!.querySelector('app-sparkline path.line')?.getAttribute('d')).toContain('M');
    expect(tiles[1]!.textContent).toContain('12% of requests'); expect(tiles[5]!.textContent).toContain('2 alerts in 24 hours');
    expect(text(root, 'app-card')).toContain('1 d 2 h'); expect(text(root, 'app-card')).toContain('3.5.4');
    expect(root.querySelectorAll('app-security-card .checks .status.on')).toHaveLength(3); expect(text(root, 'app-security-card')).toContain('1 upgrades available');
    const output = root.querySelector<HTMLDetailsElement>('.apply details')!;
    expect(output.open).toBe(false); expect(output.querySelector('summary')?.textContent).toBe('nginx -t output');
    expect(text(root, '.ranking')).toContain('example.test');
    const updates = text(root, 'app-updates-card');
    expect(updates).toContain('critical 1'); expect(updates).toContain('high 2'); expect(updates).toContain('Last check'); expect(updates).toContain('1.30.6 → 1.30.7');
    expect(text(root, 'app-notifications-card')).toContain('2 / 2'); expect(text(root, 'app-notifications-card')).toContain('3 / 1'); expect(text(root, 'app-notifications-card')).toContain('Some deliveries failed');
    for (const href of ['/updates', '/notifications', '/security', '/metrics']) expect(root.querySelector(`app-card a[href="${href}"]`)?.hasAttribute('data-variant'), href).toBe(true);
    expect(errors).not.toHaveBeenCalled(); expect(root.querySelector('[role="alert"]')).toBeNull();
  });
  it('shows a failing source inside its own card, clears its stale value and recovers on refresh', async () => {
    let fail = false; const paths: string[] = [];
    dashboardFetch(path => path === '/nginx/status' && fail ? Response.json({ error: { code: 'internal', message: 'nginx status endpoint failed' } }, { status: 500 }) : undefined, paths);
    const fixture = await renderP3(DashboardComponent), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(page.nginx.value()?.pid).toBe(42);
    fail = true; await page.refresh(); fixture.detectChanges();
    expect(page.nginx.value()).toBeNull(); expect(root.querySelectorAll('[role="alert"]')).toHaveLength(1);
    expect(text(root, '[role="alert"]')).toContain('nginx status endpoint failed'); expect(root.querySelectorAll('a.tile .tile-value')[0]?.textContent?.trim()).toBe('50');
    expect(paths.filter(path => path === '/updates/inventory')).toHaveLength(2); expect(paths.filter(path => path === '/notifications/status')).toHaveLength(2);
    fail = false; await page.refresh(); fixture.detectChanges();
    expect(page.nginx.value()?.pid).toBe(42); expect(root.querySelector('[role="alert"]')).toBeNull(); expect(page.refreshedAt()).not.toBeNull();
  });
  it('keeps a failed nginx -t output folded and escaped, and flags drift and restarts', async () => {
    dashboardFetch(path => path === '/nginx/status' ? Response.json({ ...nginxFixture, restarts: 2, drift: { detected: true, files: ['conf.d/<b>1</b>.conf'] },
      lastApply: { generationId: 7, status: 'rolled_back', error: 'nginx -t failed', nginxTestOutput: '<script>alert(1)</script> emerg' } }) : undefined);
    const fixture = await renderP3(DashboardComponent), root = fixture.nativeElement as HTMLElement;
    const apply = root.querySelector('.apply')!;
    expect(apply.classList).toContain('failed'); expect(apply.textContent).toContain('nginx -t failed'); expect(apply.querySelector<HTMLDetailsElement>('details')?.open).toBe(false);
    expect(apply.querySelector('pre')?.textContent).toContain('<script>alert(1)</script>'); expect(root.querySelector('script, .files b')).toBeNull();
    expect(text(root, '.callout.warning')).toContain('Configuration drift detected'); expect(text(root, '.files')).toContain('conf.d/<b>1</b>.conf');
    expect(root.querySelector('.figures .warn strong')?.textContent).toBe('2');
  });
  it('counts certificates inside the renewal window and sums hourly trend points', () => {
    const now = Date.parse('2027-01-10T00:00:00Z');
    expect(daysLeft(certificateFixture, now)).toBe(19); expect(daysLeft({ ...certificateFixture, notAfter: null }, now)).toBeNull();
    const points = metricsFixture().points;
    expect(hourlyRequests(points, 300)).toEqual([50]); expect(hourlyRequests(points.map(point => ({ ...point, samples: 0 })), 300)).toEqual([null]);
    expect(hourlyRequests(points, 3600)).toEqual([20, 30]);
  });
  it('counts only releases the server marks newer, not tag-prefix differences', async () => {
    const tagOnly = { ...inventoryFixture.items[0]!, component: 'zstd', label: 'zstd', version: 'v1.6.0', latestVersion: '1.6.0', newer: false };
    p3Fetch(path => path === '/updates/inventory' ? Response.json({ ...inventoryFixture, items: [...inventoryFixture.items, tagOnly] }) : undefined);
    const fixture = await renderP3(UpdatesCardComponent), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(page.newer().map(item => item.component)).toEqual(['nginx']);
    expect(text(root, 'app-updates-card')).not.toContain('v1.6.0 → 1.6.0');
  });
  it('retains known inventory on a source failure and retries without claiming unknown counts are zero', async () => {
    let fail = true;
    p3Fetch(path => path === '/updates/sources' && fail ? Response.json({ error: { code: 'internal', message: 'Source status unavailable' } }, { status: 500 }) : undefined);
    const fixture = await renderP3(UpdatesCardComponent), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(page.inventory()).toEqual(inventoryFixture); expect(page.sources()).toBeNull(); expect(page.state.error()).toContain('could not be loaded');
    expect(root.querySelector('dl.kv dd:last-of-type')?.textContent?.trim()).toBe('—');
    fail = false; await page.load(); expect(page.state.error()).toBe(''); expect(page.lastCheck()).not.toBeNull();
  });
  it('renders notification status failure and supports retry', async () => {
    let fail = true;
    p3Fetch(path => path === '/notifications/status' && fail ? Response.json({ error: { code: 'internal', message: 'Delivery status unavailable' } }, { status: 500 }) : undefined);
    const fixture = await renderP3(NotificationsCardComponent), page = fixture.componentInstance; expect(page.status()).toBeNull(); expect(page.state.error()).toContain('Delivery status unavailable'); fail = false; await page.load(); expect(page.status()?.channelsEnabled).toBe(2); expect(page.state.error()).toBe('');
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
