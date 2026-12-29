import type { Routes } from '@angular/router';
export const accountRoutes: Routes = [{ path: '', title: 'Account · Menshen', data: { title: 'Account' }, loadComponent: () => import('./account').then(m => m.AccountComponent) }];
