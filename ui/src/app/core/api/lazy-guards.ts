import { EnvironmentInjector, inject, runInInjectionContext } from '@angular/core';
import type { CanActivateFn } from '@angular/router';
import { firstValueFrom, isObservable } from 'rxjs';
import type { Role } from '@npc/shared';

function lazyGuard(name: 'authGuard' | 'setupGuard' | 'loginGuard' | Role): CanActivateFn {
  return async (route, state) => {
    const injector = inject(EnvironmentInjector);
    const guards = await import('./guards');
    const guard = name === 'authGuard' ? guards.authGuard : name === 'setupGuard' ? guards.setupGuard : name === 'loginGuard' ? guards.loginGuard : guards.roleGuard(name);
    const result = runInInjectionContext(injector, () => guard(route, state));
    return isObservable(result) ? firstValueFrom(result) : result;
  };
}
export const authGuard = lazyGuard('authGuard');
export const setupGuard = lazyGuard('setupGuard');
export const loginGuard = lazyGuard('loginGuard');
export const roleGuard = (minimum: Role): CanActivateFn => lazyGuard(minimum);
