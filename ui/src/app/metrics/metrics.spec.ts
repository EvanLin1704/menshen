import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MetricsQuerySchema } from '@npc/shared';
import { mockFetch } from '../hosts/testing';
import { MetricsComponent } from './metrics';
import { metricsFixture } from './testing';
import { navigationFor } from '../shell/navigation';

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
async function render<T>(component: import('@angular/core').Type<T>) {
  await TestBed.configureTestingModule({ imports: [component], providers: [provideRouter([])] }).compileComponents();
  const fixture = TestBed.createComponent(component); await fixture.whenStable(); fixture.detectChanges(); await fixture.whenStable(); fixture.detectChanges(); return fixture;
}
function metricsServer(paths: string[] = []) {
  return mockFetch(path => {
    if (!path.startsWith('/metrics')) return undefined;
    paths.push(path); const query = MetricsQuerySchema.parse(Object.fromEntries(new URL(path, 'http://fixture').searchParams));
    return Response.json(metricsFixture(query.range, query.hostId || null));
  });
}
const ranges = (root: HTMLElement) => [...root.querySelectorAll<HTMLInputElement>('input[name="metrics-range"]')];
const hostSelect = (root: HTMLElement) => root.querySelector<HTMLSelectElement>('#metrics-host')!;
async function settle(fixture: { whenStable(): Promise<unknown>; detectChanges(): void }) { await fixture.whenStable(); fixture.detectChanges(); }

describe('metrics page', () => {
  it('shows totals, four charts, summary sparklines, filters and stable error series slots for viewers', async () => {
    const paths: string[] = []; metricsServer(paths);
    const fixture = await render(MetricsComponent), root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('app-page-header h1')?.textContent).toBe('Traffic metrics');
    expect(root.querySelectorAll('app-chart')).toHaveLength(4); expect(root.textContent).toContain('≈');
    expect([...root.querySelectorAll('.totals .value')].map(value => value.textContent?.trim())).toEqual(['50', '4', '2', '6', '51.2 kB']);
    expect(root.querySelector('app-data-table app-sparkline')).not.toBeNull(); expect(root.textContent).toContain('example.test');
    expect(hostSelect(root).options[0]?.textContent).toContain('All hosts');
    expect(ranges(root).map(input => input.value)).toEqual(['1h', '24h', '7d', '30d']);
    expect(root.querySelector('.segmented')?.getAttribute('role')).toBe('radiogroup');
    ranges(root)[2]!.click(); await settle(fixture);
    const host = hostSelect(root); host.value = 'dead:1'; host.dispatchEvent(new Event('change')); await settle(fixture);
    expect(paths).toEqual(['/metrics?range=24h', '/metrics?range=7d', '/metrics?range=7d&hostId=dead%3A1']);
    const errors = root.querySelectorAll('app-chart')[1]!;
    expect([...errors.querySelectorAll('.legend li')].map(item => item.textContent?.trim())).toEqual(['4xx', '5xx', 'Stopped']);
    expect([...errors.querySelectorAll('.series')].map(item => item.getAttribute('data-slot'))).toEqual(['1', '2', '3']);
    expect(errors.querySelectorAll('.end-label')).toHaveLength(3);
    expect(navigationFor('viewer').slice(0, 2).map(entry => entry.path)).toEqual(['/dashboard', '/metrics']);
  });
  it('the range control and host select show the state actually loaded (24h by default, then the chosen values)', async () => {
    metricsServer();
    const fixture = await render(MetricsComponent), root = fixture.nativeElement as HTMLElement;
    expect(ranges(root).filter(input => input.checked).map(input => input.value)).toEqual(['24h']); expect(hostSelect(root).value).toBe('');
    ranges(root)[2]!.click(); await settle(fixture);
    const host = hostSelect(root); host.value = 'dead:1'; host.dispatchEvent(new Event('change')); await settle(fixture);
    expect(ranges(root).filter(input => input.checked).map(input => input.value)).toEqual(['7d']); expect(hostSelect(root).selectedOptions[0]?.value).toBe('dead:1');
    expect(root.querySelector('caption')?.textContent).toContain('7d');
  });
  it('filters to one host from its summary row and back to all hosts', async () => {
    const paths: string[] = []; metricsServer(paths);
    const fixture = await render(MetricsComponent), root = fixture.nativeElement as HTMLElement;
    const filter = root.querySelector<HTMLButtonElement>('td.actions button')!;
    expect(filter.getAttribute('aria-label')).toBe('Show only example.test'); filter.click(); await settle(fixture);
    expect(paths.at(-1)).toBe('/metrics?range=24h&hostId=proxy%3A1'); expect(hostSelect(root).value).toBe('proxy:1');
    const clear = root.querySelector<HTMLButtonElement>('td.actions button')!;
    expect(clear.getAttribute('aria-label')).toBe('Show all hosts'); clear.click(); await settle(fixture);
    expect(paths.at(-1)).toBe('/metrics?range=24h'); expect(hostSelect(root).value).toBe('');
  });
  it('keeps the newest filter response when requests complete out of order, dimming the previous frame meanwhile', async () => {
    mockFetch(path => path.startsWith('/metrics') ? Response.json(metricsFixture()) : undefined);
    const fixture = await render(MetricsComponent), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    let resolveOld: ((response: Response) => void) | undefined, resolveNew: ((response: Response) => void) | undefined;
    vi.stubGlobal('fetch', vi.fn((url: string) => new Promise<Response>(resolve => { if (url.includes('range=1h')) resolveOld = resolve; else resolveNew = resolve; })));
    page.changeRange('1h'); page.changeRange('30d'); fixture.detectChanges();
    expect(page.data()?.range).toBe('24h'); expect(page.loading()).toBe(true);
    expect(root.querySelector('app-chart')?.getAttribute('aria-busy')).toBe('true'); expect(root.querySelector('.totals')?.classList).toContain('busy');
    resolveNew!(Response.json(metricsFixture('30d')));
    await vi.waitFor(() => expect(page.data()?.range).toBe('30d'));
    resolveOld!(Response.json(metricsFixture('1h'))); await fixture.whenStable();
    expect(page.data()?.range).toBe('30d'); expect(page.loading()).toBe(false);
  });
  it('shows API errors and can retry without displaying stale values', async () => {
    let fail = false;
    mockFetch(path => path.startsWith('/metrics') ? fail ? Response.json({ error: { code: 'internal', message: 'Metrics unavailable' } }, { status: 500 }) : Response.json(metricsFixture()) : undefined);
    const fixture = await render(MetricsComponent), root = fixture.nativeElement as HTMLElement;
    expect(fixture.componentInstance.data()).not.toBeNull();
    fail = true; await fixture.componentInstance.load(); fixture.detectChanges();
    expect(root.querySelector('[role="alert"]')?.textContent).toContain('Metrics unavailable');
    expect(fixture.componentInstance.data()).toBeNull(); expect(root.querySelector('app-data-table')?.textContent).not.toContain('example.test');
    expect([...root.querySelectorAll('.totals .value')].map(value => value.textContent?.trim())).toEqual(['—', '—', '—', '—', '—']);
    fail = false; await fixture.componentInstance.load(); fixture.detectChanges();
    expect(root.querySelector('[role="alert"]')).toBeNull(); expect(root.textContent).toContain('example.test');
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
