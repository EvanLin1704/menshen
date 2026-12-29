import type { Routes } from '@angular/router';
export const auditRoutes: Routes = [{ path: '', title: 'Audit · Menshen', data: { title: 'Audit' }, loadComponent: () => import('./audit').then(m => m.AuditComponent) }];
