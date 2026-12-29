import { message } from '../core/i18n/i18n';
import type { Routes } from '@angular/router';

export const notificationPages = [['channels', 'Channels'], ['events', 'Events'], ['delivery', 'Delivery log'], ['settings', 'Settings']] as const;
export const notificationsRoutes: Routes = [{
  path: '', children: [
    { path: '', pathMatch: 'full', redirectTo: 'channels' },
    ...notificationPages.map(([page, title]) => ({
      path: page, data: { page, title: message('Notifications · {title}', { title: message(title) }) },
      loadComponent: page === 'channels' ? () => import('./channels').then(m => m.ChannelsComponent) :
        page === 'settings' ? () => import('./settings').then(m => m.NotificationSettingsComponent) : () => import('./logs').then(m => m.NotificationLogsComponent),
    })),
  ],
}];
