import type { Routes } from '@angular/router';
export const loginRoutes: Routes = [{ path: '', title: 'Sign in · Menshen', data: { title: 'Sign in' }, loadComponent: () => import('./login').then(m => m.LoginComponent) }];
