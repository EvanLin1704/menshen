import type { Routes } from '@angular/router';
export const logsRoutes: Routes = [{ path: '', data: { title: 'Access log' }, loadComponent: () => import('./logs').then(m => m.LogsComponent) }];
