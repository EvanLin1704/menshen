import type { Routes } from '@angular/router';
import { roleGuard } from '../core/api/lazy-guards';

export const accessListsRoutes: Routes = [
  { path: '', data: { title: 'Access lists' }, loadComponent: () => import('./access-list-list').then(m => m.AccessListListComponent), children: [
    { path: 'new', canActivate: [roleGuard('operator')], data: { title: 'Add access list' }, loadComponent: () => import('./access-list-form').then(m => m.AccessListFormComponent) },
    { path: ':id/edit', canActivate: [roleGuard('operator')], data: { title: 'Edit access list' }, loadComponent: () => import('./access-list-form').then(m => m.AccessListFormComponent) },
  ] },
];
