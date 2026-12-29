import { message } from '../core/i18n/i18n';
import type { Routes } from '@angular/router';

export const updatesPages = [['inventory', 'Inventory'], ['releases', 'Releases'], ['advisories', 'Advisories'], ['sources', 'Sources'], ['policy', 'Policy']] as const;
export const updatesRoutes: Routes = [{
  path: '', children: [
    { path: '', pathMatch: 'full', redirectTo: 'inventory' },
    ...updatesPages.map(([page, title]) => ({
      path: page, data: { page, title: message('Updates · {title}', { title: message(title) }) },
      loadComponent: page === 'policy' ? () => import('./policy').then(m => m.UpdatePolicyComponent) : () => import('./updates').then(m => m.UpdatesComponent),
    })),
  ],
}];
