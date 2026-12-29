import type { Routes } from '@angular/router';
import { roleGuard } from '../core/api/lazy-guards';

export const certificatesRoutes: Routes = [
  { path: 'dns-credentials', data: { title: 'DNS credentials' }, loadComponent: () => import('./dns-credentials').then(m => m.DnsCredentialsComponent) },
  { path: '', data: { title: 'Certificates' }, loadComponent: () => import('./certificate-list').then(m => m.CertificateListComponent), children: [
    { path: 'request', canActivate: [roleGuard('operator')], data: { title: 'Add certificate' }, loadComponent: () => import('./certificate-request').then(m => m.CertificateRequestComponent) },
    { path: 'new', redirectTo: 'request' },
    { path: ':id', data: { title: 'Certificate details' }, loadComponent: () => import('./certificate-detail').then(m => m.CertificateDetailComponent) },
  ] },
];
