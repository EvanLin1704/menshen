import type { Routes } from '@angular/router';
export const dashboardRoutes: Routes = [{ path: '', title: 'Dashboard · Menshen', data: { title: 'Dashboard' }, loadComponent: () => import('./dashboard').then(m => m.DashboardComponent) }];
