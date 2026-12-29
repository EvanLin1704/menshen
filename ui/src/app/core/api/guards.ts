import { inject } from '@angular/core';
import type { CanActivateFn } from '@angular/router';
import { Router } from '@angular/router';
import { SetupStatusSchema } from '@npc/shared';
import type { Role } from '@npc/shared';
import { ApiClient, ApiClientError, safeNext } from './api-client';
import { hasRole, SessionStore } from './session.store';

export const setupGuard: CanActivateFn = async () => {
  const api = inject(ApiClient), router = inject(Router), store = inject(SessionStore);
  try {
    if ((await api.get('/setup/status', SetupStatusSchema)).required) return true;
    try { await store.bootstrap(api); } catch { }
    return router.parseUrl(store.user() ? '/dashboard' : '/login');
  } catch { return router.parseUrl('/login'); }
};

export const authGuard: CanActivateFn = async (_route, state) => {
  const api = inject(ApiClient), router = inject(Router), store = inject(SessionStore);
  try { await store.bootstrap(api); }
  catch (error) {
    if (error instanceof ApiClientError && error.code === 'setup_required') return router.parseUrl('/setup');
  }
  return store.user() ? true : router.createUrlTree(['/login'], { queryParams: { next: state.url } });
};

export const loginGuard: CanActivateFn = async route => {
  const api = inject(ApiClient), router = inject(Router), store = inject(SessionStore);
  try { await store.bootstrap(api); }
  catch (error) { if (error instanceof ApiClientError && error.code === 'setup_required') return router.parseUrl('/setup'); }
  return store.user() ? router.parseUrl(safeNext(route.queryParamMap.get('next'))) : true;
};

export function roleGuard(minimum: Role): CanActivateFn {
  return () => hasRole(inject(SessionStore).role(), minimum) || inject(Router).parseUrl('/dashboard');
}
