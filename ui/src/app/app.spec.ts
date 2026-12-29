import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { App } from './app';
import { routes } from './app.routes';
import { HealthService } from './services/health.service';
import { SessionStore } from './core/api/session.store';
import { sessionFixture } from './core/api/test-fixtures';

afterEach(() => { vi.unstubAllGlobals(); localStorage.clear(); document.documentElement.removeAttribute('data-theme'); });
describe('App', () => {
  it('creates the standalone root', async () => {
    await TestBed.configureTestingModule({ imports: [App], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(App); await fixture.whenStable(); expect(fixture.componentInstance).toBeTruthy();
  });
  it('renders the guarded dashboard, route titles and keyboard shell controls', async () => {
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('Offline')));
    TestBed.configureTestingModule({ providers: [provideRouter(routes)] }); TestBed.inject(SessionStore).set(sessionFixture);
    const harness = await RouterTestingHarness.create('/'); await harness.fixture.whenStable(); harness.detectChanges();
    const root = harness.routeNativeElement;
    expect(root?.textContent).toContain('Unavailable'); expect(root?.querySelector('h1')?.textContent).toBe('Dashboard');
    const collapse = root?.querySelector<HTMLButtonElement>('button[aria-controls="main-navigation"]'); collapse?.click(); harness.detectChanges();
    expect(collapse?.getAttribute('aria-expanded')).toBe('false');
    root?.querySelector<HTMLButtonElement>('button[aria-pressed]')?.click(); await harness.fixture.whenStable();
    expect(localStorage.getItem('npc.theme')).toBe('dark');
    const links = root?.querySelectorAll<HTMLAnchorElement>('nav a'); links?.[0]?.focus();
    links?.[0]?.dispatchEvent(new KeyboardEvent('keydown', { key: 'ArrowDown', bubbles: true })); expect(document.activeElement).toBe(links?.[1]);
    links?.[1]?.dispatchEvent(new KeyboardEvent('keydown', { key: 'End', bubbles: true })); expect(document.activeElement).toBe(links?.[links.length - 1]);
    await harness.navigateByUrl('/hosts/proxy'); expect(harness.routeNativeElement?.querySelector('h1')?.textContent).toBe('Proxy hosts');
  });
});
describe('HealthService', () => {
  it('accepts a valid shared health response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ status: 'ok', version: '0.1.0', uptimeSeconds: 12 })));
    const service = TestBed.inject(HealthService); await service.refresh();
    expect(service.state()).toEqual({ status: 'ok', health: { status: 'ok', version: '0.1.0', uptimeSeconds: 12 } });
  });
  it.each([Response.json({ status: 'ok', uptimeSeconds: -1 }), new Response('Unavailable', { status: 503 })])('handles invalid/failed responses', async response => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(response)); const service = TestBed.inject(HealthService); await service.refresh(); expect(service.state().status).toBe('unavailable');
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
