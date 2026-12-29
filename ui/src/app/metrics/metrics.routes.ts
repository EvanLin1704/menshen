import type { Routes } from '@angular/router';
export const metricsRoutes: Routes = [{ path: '', title: 'Metrics · Menshen', data: { title: 'Metrics' }, loadComponent: () => import('./metrics').then(m => m.MetricsComponent) }];
