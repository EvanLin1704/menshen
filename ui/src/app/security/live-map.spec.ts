import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, convertToParamMap, provideRouter } from '@angular/router';
import type { LiveEvent, LiveSnapshot, LiveTick } from '@npc/shared';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { ConfirmTestHost } from '../ui/confirm/confirm.testing';
import { Globe, Rotation, WorldDataSchema, prepareWorld, toVector, traceRing } from './live/globe';
import type { GlobeContext } from './live/globe';
import { applyTick, fromSnapshot, intensities, requestRate, sumTotals, topCountries } from './live/live-state';
import { SecurityLiveMapComponent } from './live-map';
import { SecurityOperationsComponent } from './operations';
import { fetchUrl, securityFetch } from './testing';

const world = { step: 10, countries: [
  { c: 'TW', p: [[1200, 220, 1220, 220, 1220, 250, 1200, 250, 1200, 220]] },
  { c: 'US', p: [[-1000, 300, -800, 300, -800, 450, -1000, 450, -1000, 300]] },
], points: { TW: [1210, 235], US: [-900, 380], SG: [1038, 13] } };
const event = (id: number, extra: Partial<LiveEvent> = {}): LiveEvent => ({ id, at: `2026-11-11T08:00:0${id % 10}Z`, sourceIp: '203.0.113.9', country: 'US',
  hostKind: 'proxy', hostId: 3, hostName: 'nas.example.test', method: 'GET', path: '/.env', status: 403, ...extra });
const snapshot = (extra: Partial<LiveSnapshot> = {}): LiveSnapshot => ({ at: '2026-11-11T08:00:00Z', available: true, geoip: true,
  countries: [{ country: 'US', requests: 40, stopped: 2 }, { country: 'TW', requests: 100, stopped: 0 }, { country: 'ZZ', requests: 5, stopped: 0 }],
  events: [event(1), event(2, { sourceIp: '198.51.100.4', country: 'SG', hostKind: null, hostId: null, hostName: null })], ...extra });
const tick = (seconds: number, extra: Partial<LiveTick> = {}): LiveTick => ({ at: `2026-11-11T08:00:${String(seconds).padStart(2, '0')}Z`, available: true,
  countries: [{ country: 'US', requests: 10, stopped: 1 }], events: [event(3, { path: '/wp-login.php' })], dropped: 0, ...extra });

class FakeEventSource {
  static readonly CONNECTING = 0; static readonly OPEN = 1; static readonly CLOSED = 2;
  static instances: FakeEventSource[] = [];
  readyState = FakeEventSource.CONNECTING;
  private readonly listeners = new Map<string, ((event: Event) => void)[]>();
  constructor(readonly url: string) { FakeEventSource.instances.push(this); }
  addEventListener(type: string, listener: (event: Event) => void): void { this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]); }
  close(): void { this.readyState = FakeEventSource.CLOSED; }
  emit(type: string, data?: unknown): void {
    if (type === 'open') this.readyState = FakeEventSource.OPEN;
    const message = data === undefined ? new Event(type) : new MessageEvent(type, { data: JSON.stringify(data) });
    for (const listener of this.listeners.get(type) ?? []) listener(message);
  }
}

beforeEach(() => localStorage.setItem('npc.language', 'en'));
afterEach(() => localStorage.removeItem('npc.language'));

function recorder() {
  const calls: string[] = [];
  const ctx = new Proxy({}, { get: (_, name: string) => (...args: unknown[]) => { calls.push(`${name}(${args.map(value => typeof value === 'number' ? value.toFixed(2) : String(value)).join(',')})`); },
    set: () => true }) as unknown as GlobeContext;
  return { ctx, calls };
}

describe('Live map geometry', () => {
  it('projects the view centre to the middle and the far side behind the globe', () => {
    const rotation = new Rotation(121, 23.5);
    const [x, y, z] = rotation.apply(...toVector(121, 23.5));
    expect(Math.abs(x)).toBeLessThan(1e-9); expect(Math.abs(y)).toBeLessThan(1e-9); expect(z).toBeCloseTo(1, 9);
    expect(rotation.apply(...toVector(-59, -23.5))[2]).toBeCloseTo(-1, 9);
    const back = rotation.invert(0.3, -0.2)!;
    const [bx, by] = rotation.apply(...toVector(back[0], back[1]));
    expect(bx).toBeCloseTo(0.3, 6); expect(by).toBeCloseTo(-0.2, 6);
    expect(rotation.invert(0.9, 0.9)).toBeNull();
  });
  it('clips rings at the horizon: hidden rings draw nothing, crossing rings follow the rim', () => {
    const prepared = prepareWorld(WorldDataSchema.parse(world)), us = prepared.countries.find(country => country.code === 'US')!.rings[0]!;
    const disc = { cx: 100, cy: 100, r: 90 };
    const hidden = recorder();
    expect(traceRing(hidden.ctx, us, new Rotation(121, 0), disc)).toBe(false); expect(hidden.calls).toEqual([]);
    const front = recorder();
    expect(traceRing(front.ctx, us, new Rotation(-90, 37), disc)).toBe(true);
    expect(front.calls.some(call => call.startsWith('arc('))).toBe(false); expect(front.calls.at(-1)).toBe('closePath()');
    const edge = recorder();
    expect(traceRing(edge.ctx, us, new Rotation(0, 0), disc)).toBe(true);
    expect(edge.calls.filter(call => call.startsWith('arc('))).toHaveLength(1);
  });
  it('finds countries under the pointer, including label-point-only ones, and keeps arcs bounded', () => {
    const globe = new Globe(prepareWorld(WorldDataSchema.parse(world)));
    globe.lon = 121; globe.lat = 23.5;
    expect(globe.hit(200, 150, 400, 300)).toBe('TW');
    expect(globe.hit(5, 5, 400, 300)).toBeNull();
    expect(globe.addStopped('US', 0)).toBe(true); expect(globe.addStopped('ZZ', 0)).toBe(false); expect(globe.busy).toBe(true);
    for (let i = 0; i < 200; i++) globe.addStopped('US', i);
    const draw = recorder(); globe.draw(draw.ctx, 400, 300, 10_000, { ocean: 'o', land: 'l', border: 'b', graticule: 'g', lit: 'p', stopped: 'r', target: 't', halo: 'h' });
    expect(globe.busy).toBe(false);
  });
});

describe('Live map state', () => {
  it('starts from the snapshot, adds tick deltas and keeps the newest events first', () => {
    const start = fromSnapshot(snapshot());
    expect(sumTotals(start.totals)).toEqual({ requests: 145, stopped: 2, countries: 2 });
    expect(start.events.map(item => item.id)).toEqual([2, 1]);
    const next = applyTick(applyTick(start, tick(1)), tick(3, { events: [event(4)], dropped: 7 }));
    expect(next.totals.get('US')).toEqual({ requests: 60, stopped: 4 });
    expect(next.events.map(item => item.id)).toEqual([4, 3, 2, 1]);
    expect(next.dropped).toBe(7);
    expect(requestRate(next)).toBe(5);
    expect(topCountries(next.totals).map(row => row.country)).toEqual(['TW', 'US', 'ZZ']);
    const strength = intensities(next.totals);
    expect(strength.get('TW')).toBe(1); expect(strength.get('US')).toBeGreaterThan(0.5); expect(strength.has('ZZ')).toBe(false);
  });
  it('caps the event list at 100', () => {
    const many = Array.from({ length: 100 }, (_, i) => event(i + 10));
    expect(applyTick(fromSnapshot(snapshot()), tick(1, { events: many })).events).toHaveLength(100);
  });
});

describe('Live map page', () => {
  beforeEach(() => { FakeEventSource.instances = []; localStorage.removeItem('npc.live.target'); vi.stubGlobal('EventSource', FakeEventSource); });
  afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); vi.useRealTimers(); localStorage.removeItem('npc.live.target'); });
  async function render() {
    securityFetch(path => path === '/assets/world.json' ? Response.json(world) : undefined);
    await TestBed.configureTestingModule({ imports: [SecurityLiveMapComponent], providers: [provideRouter([])] }).compileComponents();
    TestBed.inject(SessionStore).set(sessionFixture);
    const fixture = TestBed.createComponent(SecurityLiveMapComponent); fixture.detectChanges(); await fixture.whenStable();
    const source = FakeEventSource.instances.at(-1)!;
    return { fixture, source, root: fixture.nativeElement as HTMLElement, update: async () => { fixture.detectChanges(); await fixture.whenStable(); } };
  }
  it('opens the stream and renders totals, top countries and stopped requests with links to their alerts', async () => {
    const { source, root, update } = await render();
    expect(source.url).toBe('/api/v1/security/live');
    expect(root.textContent).toContain('Waiting for live data…');
    source.emit('open'); source.emit('snapshot', snapshot()); await update();
    expect(root.querySelector('.connection')?.textContent).toContain('Live');
    expect([...root.querySelectorAll('.stat .value')].map(item => item.textContent?.trim())).toEqual(['—', '145', '2', '2']);
    expect(root.querySelector('.ranking li .code')?.textContent).toBe('TW');
    const first = root.querySelector<HTMLAnchorElement>('.event-list a')!;
    expect(first.getAttribute('href')).toBe('/alerts?ip=198.51.100.4');
    expect(first.textContent).toContain('Default site'); expect(first.textContent).toContain('/.env');
    source.emit('tick', tick(1)); source.emit('tick', tick(2)); await update();
    expect(root.querySelector('.event-list a')?.textContent).toContain('/wp-login.php');
    expect(root.querySelectorAll('.stat .value')[1]?.textContent?.trim()).toBe('165');
    expect(root.querySelectorAll('.stat .value')[0]?.textContent?.trim()).toBe('10');
  });
  it('ignores events that do not match the contract', async () => {
    const { source, root, update } = await render();
    source.emit('snapshot', { ...snapshot(), events: [{ ...event(1), sourceIp: 'not-an-ip' }] }); await update();
    expect(root.textContent).toContain('Waiting for live data…');
  });
  it('says when GeoIP is off and when nginx counters are unavailable', async () => {
    const { source, root, update } = await render();
    source.emit('snapshot', snapshot({ geoip: false, available: false })); await update();
    expect(root.textContent).toContain('GeoIP is off or its database is missing, so countries are unknown and no arcs are drawn.');
    expect(root.querySelector('a[href="/security/visitor-ip#geoip"]')).not.toBeNull();
    expect(root.textContent).toContain('nginx live counters cannot be read right now.');
  });
  it('remembers the server location and lists countries by name', async () => {
    const { fixture, root, update } = await render();
    await vi.waitFor(() => expect(fixture.componentInstance.countryOptions().length).toBe(3));
    await update();
    expect([...root.querySelectorAll('.target option')].map(option => option.getAttribute('value'))).toEqual(['SG', 'TW', 'US']);
    fixture.componentInstance.setTarget('US'); fixture.componentInstance.setTarget('bad');
    expect(localStorage.getItem('npc.live.target')).toBe('US'); expect(fixture.componentInstance.target()).toBe('US');
  });
  it('gives its stream back while the tab is in the background and opens a new one afterwards', async () => {
    const { source, root, update } = await render(); const close = vi.spyOn(source, 'close');
    source.emit('open'); source.emit('snapshot', snapshot());
    const hidden = vi.spyOn(document, 'hidden', 'get').mockReturnValue(true);
    document.dispatchEvent(new Event('visibilitychange')); await update();
    expect(close).toHaveBeenCalled(); expect(FakeEventSource.instances).toHaveLength(1);
    hidden.mockReturnValue(false); document.dispatchEvent(new Event('visibilitychange')); await update();
    expect(FakeEventSource.instances).toHaveLength(2); FakeEventSource.instances[1]!.emit('open'); await update();
    expect(root.querySelector('.connection')?.textContent).toContain('Live');
  });
  it('reconnects after the stream closes and lets the API client handle an expired session', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    const { source, root, update } = await render();
    source.readyState = FakeEventSource.CLOSED; source.emit('error'); await update();
    expect(root.textContent).toContain('The live connection dropped.');
    vi.advanceTimersByTime(10_000);
    expect(FakeEventSource.instances).toHaveLength(2);
  });
});

describe('Alerts opened from the live map', () => {
  afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
  it('applies ?ip= as the alerts filter', async () => {
    const mock = securityFetch();
    await TestBed.configureTestingModule({ imports: [SecurityOperationsComponent, ConfirmTestHost], providers: [provideRouter([]), { provide: ActivatedRoute,
      useValue: { snapshot: { data: { list: 'alerts' }, paramMap: convertToParamMap({}), queryParamMap: convertToParamMap({ ip: '203.0.113.9' }) } } }] }).compileComponents();
    TestBed.inject(SessionStore).set(sessionFixture);
    const fixture = TestBed.createComponent(SecurityOperationsComponent); await fixture.whenStable(); fixture.detectChanges();
    const alertCalls = mock.mock.calls.map(call => fetchUrl(call[0])).filter(url => url.includes('/security/alerts?'));
    expect(alertCalls).toHaveLength(1); expect(alertCalls[0]).toContain('ip=203.0.113.9');
    expect((fixture.nativeElement as HTMLElement).querySelector<HTMLInputElement>('#alert-ip')?.value).toBe('203.0.113.9');
  });
});
