import type { Routes } from '@angular/router';
import { roleGuard } from '../core/api/lazy-guards';

export const hostsRoutes: Routes = (['proxy', 'redirection', '404', 'streams'] as const).map(kind => {
  const title = kind === '404' ? '404 hosts' : kind === 'streams' ? 'Streams' : kind === 'proxy' ? 'Proxy hosts' : 'Redirection hosts';
  return {
    path: kind, data: { kind, title }, loadComponent: () => import('./host-list').then(m => m.HostListComponent), children: [
      { path: 'new', canActivate: [roleGuard('operator')], data: { kind, title: 'Create host' }, loadComponent: () => import('./host-form').then(m => m.HostFormComponent) },
      { path: ':id/edit', canActivate: [roleGuard('operator')], data: { kind, title: 'Edit host' }, loadComponent: () => import('./host-form').then(m => m.HostFormComponent) },
    ],
  };
});
