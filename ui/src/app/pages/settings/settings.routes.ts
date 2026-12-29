import type { Routes } from '@angular/router';
export const settingsRoutes: Routes = [
  { path: 'backup', title: 'Settings · Backup · Menshen', data: { title: 'Settings · Backup' }, loadComponent: () => import('../../backup/backup').then(m => m.BackupComponent) },
  { path: '', title: 'Settings · Menshen', data: { title: 'Settings' }, loadComponent: () => import('./settings').then(m => m.SettingsComponent) },
];
