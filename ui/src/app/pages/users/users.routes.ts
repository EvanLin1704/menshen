import type { Routes } from '@angular/router';
export const usersRoutes: Routes = [{ path: '', title: 'Users · Menshen', data: { title: 'Users' }, loadComponent: () => import('./users').then(m => m.UsersComponent) }];
