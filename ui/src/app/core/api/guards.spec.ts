import { TestBed } from '@angular/core/testing';
import { convertToParamMap, provideRouter, Router } from '@angular/router';
import type { ActivatedRouteSnapshot, RouterStateSnapshot } from '@angular/router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { authGuard, loginGuard, roleGuard, setupGuard } from './guards';
import { SessionStore } from './session.store';
import { sessionFixture } from './test-fixtures';

const route = {} as ActivatedRouteSnapshot, state = { url: '/audit' } as RouterStateSnapshot;
beforeEach(() => TestBed.configureTestingModule({ providers: [provideRouter([])] }));
afterEach(() => vi.unstubAllGlobals());
describe('functional guards', () => {
  it('bootstrap loads the cookie session before entering', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(sessionFixture)));
    expect(await TestBed.runInInjectionContext(() => authGuard(route, state))).toBe(true);
    expect(TestBed.inject(SessionStore).csrfToken()).toBe(sessionFixture.csrfToken);
  });
  it('redirects an anonymous user to login with next', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: { code: 'unauthenticated', message: 'Sign in' } }, { status: 401 })));
    const result = await TestBed.runInInjectionContext(() => authGuard(route, state));
    expect(TestBed.inject(Router).serializeUrl(result as ReturnType<Router['parseUrl']>)).toBe('/login?next=%2Faudit');
  });
  it('redirects first-run sessions to setup', async () => {
    vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockResolvedValue(true);
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: { code: 'setup_required', message: 'Setup' } }, { status: 403 })));
    const result = await TestBed.runInInjectionContext(() => authGuard(route, state));
    expect(TestBed.inject(Router).serializeUrl(result as ReturnType<Router['parseUrl']>)).toBe('/setup');
  });
  it('permits setup only on a fresh instance', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ required: true })));
    expect(await TestBed.runInInjectionContext(() => setupGuard(route, state))).toBe(true);
  });
  it('sends installed, authenticated instances away from setup', async () => {
    TestBed.inject(SessionStore).set(sessionFixture);
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ required: false })));
    const result = await TestBed.runInInjectionContext(() => setupGuard(route, state));
    expect(TestBed.inject(Router).serializeUrl(result as ReturnType<Router['parseUrl']>)).toBe('/dashboard');
  });
  it('restores an existing cookie on login and redirects to next with CSRF ready', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(sessionFixture)));
    const loginRoute = { queryParamMap: convertToParamMap({ next: '/account' }) } as ActivatedRouteSnapshot;
    const result = await TestBed.runInInjectionContext(() => loginGuard(loginRoute, state));
    expect(TestBed.inject(Router).serializeUrl(result as ReturnType<Router['parseUrl']>)).toBe('/account');
    expect(TestBed.inject(SessionStore).csrfToken()).toBe(sessionFixture.csrfToken);
  });
  it('allows anonymous login after the cookie probe returns 401', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: { code: 'unauthenticated', message: 'Sign in' } }, { status: 401 })));
    expect(await TestBed.runInInjectionContext(() => loginGuard(route, state))).toBe(true);
  });
  it.each(['viewer', 'operator', 'admin'] as const)('enforces cumulative roles for %s', role => {
    TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
    expect(TestBed.runInInjectionContext(() => roleGuard('viewer')(route, state))).toBe(true);
    const result = TestBed.runInInjectionContext(() => roleGuard('admin')(route, state));
    if (role === 'admin') expect(result).toBe(true); else expect(result).not.toBe(true);
  });
});
