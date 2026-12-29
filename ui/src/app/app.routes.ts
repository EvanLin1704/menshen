import type { Routes } from '@angular/router';
import { authGuard, loginGuard, roleGuard, setupGuard } from './core/api/lazy-guards';

export const routes: Routes = [
  { path: 'setup', canActivate: [setupGuard], loadChildren: () => import('./pages/setup/setup.routes').then(m => m.setupRoutes) },
  { path: 'login', canActivate: [loginGuard], loadChildren: () => import('./pages/login/login.routes').then(m => m.loginRoutes) },
  {
    path: '', canActivate: [authGuard], canActivateChild: [authGuard],
    loadComponent: () => import('./shell/shell').then(m => m.ShellComponent),
    children: [
      { path: '', pathMatch: 'full', redirectTo: 'dashboard' },
      { path: 'dashboard', loadChildren: () => import('./pages/dashboard/dashboard.routes').then(m => m.dashboardRoutes) },
      { path: 'metrics', loadChildren: () => import('./metrics/metrics.routes').then(m => m.metricsRoutes) },
      { path: 'logs', loadChildren: () => import('./logs/logs.routes').then(m => m.logsRoutes) },
      { path: 'account', loadChildren: () => import('./pages/account/account.routes').then(m => m.accountRoutes) },
      { path: 'users', canActivate: [roleGuard('admin')], loadChildren: () => import('./pages/users/users.routes').then(m => m.usersRoutes) },
      { path: 'audit', loadChildren: () => import('./pages/audit/audit.routes').then(m => m.auditRoutes) },
      { path: 'blocklist', loadChildren: () => import('./security/lists.routes').then(m => m.blocklistRoutes) },
      { path: 'allowlist', loadChildren: () => import('./security/lists.routes').then(m => m.allowlistRoutes) },
      { path: 'alerts', loadChildren: () => import('./security/lists.routes').then(m => m.alertsRoutes) },
      { path: 'security', loadChildren: () => import('./security/security.routes').then(m => m.securityRoutes) },
      { path: 'updates', loadChildren: () => import('./updates/updates.routes').then(m => m.updatesRoutes) },
      { path: 'notifications', loadChildren: () => import('./notifications/notifications.routes').then(m => m.notificationsRoutes) },
      { path: 'ai-assistant', canActivate: [roleGuard('admin')], loadChildren: () => import('./ai-assistant/ai-assistant.routes').then(m => m.aiAssistantRoutes) },
      { path: 'settings', canActivate: [roleGuard('admin')], loadChildren: () => import('./pages/settings/settings.routes').then(m => m.settingsRoutes) },
      { path: 'hosts', pathMatch: 'full', redirectTo: 'hosts/proxy' },
      { path: 'hosts', loadChildren: () => import('./hosts/hosts.routes').then(m => m.hostsRoutes) },
      { path: 'access-lists', loadChildren: () => import('./access-lists/access-lists.routes').then(m => m.accessListsRoutes) },
      { path: 'certificates', loadChildren: () => import('./certificates/certificates.routes').then(m => m.certificatesRoutes) },
    ],
  },
  { path: '**', redirectTo: 'dashboard' },
];
