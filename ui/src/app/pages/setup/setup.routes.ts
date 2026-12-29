import type { Routes } from '@angular/router';
export const setupRoutes: Routes = [{ path: '', title: 'Set up · Menshen', data: { title: 'Set up' }, loadComponent: () => import('./setup').then(m => m.SetupComponent) }];
