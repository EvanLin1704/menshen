import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ThemeService } from './theme.service';
import { navigationFor } from './navigation';
import { ShellComponent } from './shell';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { ToastService } from '../ui/toast/toast.service';

afterEach(() => { localStorage.clear(); document.documentElement.removeAttribute('data-theme'); vi.unstubAllGlobals(); vi.restoreAllMocks(); });
describe('theme persistence', () => {
  it('loads a saved preference and persists a toggle', () => {
    localStorage.setItem('npc.theme', 'dark'); const theme = TestBed.inject(ThemeService); TestBed.tick();
    expect(theme.dark()).toBe(true); expect(document.documentElement.getAttribute('data-theme')).toBe('dark');
    theme.toggle(); TestBed.tick(); expect(localStorage.getItem('npc.theme')).toBe('light'); expect(theme.dark()).toBe(false);
  });
  it('falls back to prefers-color-scheme and follows changes', () => {
    let listener: ((event: { matches: boolean }) => void) | undefined;
    vi.stubGlobal('matchMedia', vi.fn(() => ({ matches: true, addEventListener: (_type: string, fn: (event: { matches: boolean }) => void) => { listener = fn; }, removeEventListener: vi.fn() })));
    const theme = TestBed.inject(ThemeService); expect(theme.dark()).toBe(true);
    listener?.({ matches: false }); expect(theme.dark()).toBe(false);
  });
  it('works when storage throws', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new DOMException('Denied'); });
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new DOMException('Denied'); });
    const theme = TestBed.inject(ThemeService); expect(() => theme.toggle()).not.toThrow();
  });
});
describe('role navigation', () => {
  it.each(['viewer', 'operator'] as const)('hides admin destinations for %s while retaining read pages', async role => {
    await TestBed.configureTestingModule({ imports: [ShellComponent], providers: [provideRouter([])] }).compileComponents();
    TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
    const fixture = TestBed.createComponent(ShellComponent); await fixture.whenStable();
    const root = fixture.nativeElement as HTMLElement, text = root.querySelector('nav')?.textContent;
    expect(text).toContain('Certificates'); expect(text).toContain('Audit'); expect(text).not.toContain('Users'); expect(text).not.toContain('Settings'); expect(text).not.toContain('AI assistant');
    expect(root.querySelector('summary')?.textContent).toContain(role); expect(root.querySelector('a[href="/account"]')).toBeTruthy();
  });
  it.each(['viewer', 'admin'] as const)('offers the source code to %s in the user menu', async role => {
    await TestBed.configureTestingModule({ imports: [ShellComponent], providers: [provideRouter([])] }).compileComponents();
    TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
    const fixture = TestBed.createComponent(ShellComponent); await fixture.whenStable();
    const link = (fixture.nativeElement as HTMLElement).querySelector<HTMLAnchorElement>('.menu-items a[target="_blank"]');
    expect(link?.textContent).toContain('Source code (AGPL-3.0)'); expect(link?.href).toBe('https://github.com/EvanLin1704/menshen'); expect(link?.rel).toBe('noopener noreferrer');
  });
  it('includes all requested destinations for admins', () => {
    expect(navigationFor('admin').map(entry => entry.path)).toEqual(['/dashboard', '/metrics', '/logs', '/hosts/proxy', '/hosts/redirection', '/hosts/404', '/hosts/streams', '/blocklist', '/allowlist', '/alerts', '/access-lists', '/certificates', '/security', '/updates', '/notifications', '/users', '/audit', '/ai-assistant', '/settings', '/settings/backup']);
    expect(navigationFor(null)).toEqual([]);
  });
});

describe('open proposals in the navigation', () => {
  async function shell(role: 'admin' | 'operator', answer: () => Response | Promise<Response>) {
    const mock = vi.fn<typeof fetch>().mockImplementation(() => Promise.resolve(answer())); vi.stubGlobal('fetch', mock);
    TestBed.configureTestingModule({ imports: [ShellComponent], providers: [provideRouter([{ path: '**', children: [] }])] });
    TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
    const fixture = TestBed.createComponent(ShellComponent), root = fixture.nativeElement as HTMLElement;
    const settle = async () => { await new Promise(resolve => setTimeout(resolve)); await fixture.whenStable(); fixture.detectChanges(); };
    await TestBed.inject(Router).navigateByUrl('/dashboard'); await settle();
    return { mock, fixture, root, settle, entry: () => root.querySelector<HTMLElement>('nav a[href="/ai-assistant"]')! };
  }
  const counted = (total: number) => Response.json({ items: [], page: 1, perPage: 1, total });

  it('shows the number to administrators and loads it after navigation and when the window regains the focus', async () => {
    let total = 3; const { mock, entry, fixture, settle } = await shell('admin', () => counted(total));
    expect(mock.mock.calls.map(([path]) => path)).toEqual(['/api/v1/mcp/proposals?status=pending&page=1&perPage=1']);
    expect(entry().querySelector('.nav-count')?.textContent).toBe('3'); expect(entry().getAttribute('aria-label')).toBe('AI assistant, proposals awaiting approval: 3');
    fixture.componentInstance.collapsed.set(true); await settle(); expect(entry().querySelector('.nav-count')?.textContent).toBe('3');
    total = 1; window.dispatchEvent(new Event('focus')); await settle(); expect(entry().querySelector('.nav-count')?.textContent).toBe('1');
    total = 0; await TestBed.inject(Router).navigateByUrl('/audit'); await settle(); expect(mock).toHaveBeenCalledTimes(3);
    expect(entry().querySelector('.nav-count')).toBeNull(); expect(entry().getAttribute('aria-label')).toBe('AI assistant');
  });
  it('does not ask on a timer', async () => {
    const { mock } = await shell('admin', () => counted(3)); vi.useFakeTimers();
    try { await vi.advanceTimersByTimeAsync(3_600_000); expect(mock).toHaveBeenCalledTimes(1); } finally { vi.useRealTimers(); }
  });
  it('does not ask for other roles', async () => {
    const { mock, root } = await shell('operator', () => counted(3)); window.dispatchEvent(new Event('focus')); expect(mock).not.toHaveBeenCalled(); expect(root.querySelector('.nav-count')).toBeNull();
  });
  it.each([['500', () => Response.json({ error: { code: 'internal', message: 'Broken' } }, { status: 500 })], ['401', () => Response.json({ error: { code: 'unauthenticated', message: 'Authentication required' } }, { status: 401 })],
    ['an outage', () => Promise.reject(new TypeError('offline'))]])('shows nothing after %s: no number, no toast, no sign-out', async (_case, answer) => {
    const { mock, entry } = await shell('admin', answer); expect(mock).toHaveBeenCalledTimes(1); expect(entry().querySelector('.nav-count')).toBeNull();
    expect(TestBed.inject(ToastService).items()).toEqual([]); expect(TestBed.inject(SessionStore).user()).not.toBeNull(); expect(TestBed.inject(Router).url).toBe('/dashboard');
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
