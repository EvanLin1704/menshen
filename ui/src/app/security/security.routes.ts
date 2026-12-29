import { inject } from '@angular/core';
import { message } from '../core/i18n/i18n';
import { Router } from '@angular/router';
import type { Route, Routes } from '@angular/router';

export const securityPages = [
  ['waf', 'WAF'], ['ips', 'IPS'], ['crowdsec', 'CrowdSec'], ['visitor-ip', 'Visitor IP'], ['admin', 'Admin access'],
] as const;
export const movedPages = [
  ['overview', '/dashboard', ''], ['live', '/dashboard', ''], ['decisions', '/blocklist', ''], ['allowlists', '/allowlist', ''], ['alerts', '/alerts', ''],
  ['waf-catalogue', '/security/waf/protection', ''], ['captcha', '/security/waf', 'captcha'], ['hub', '/security/crowdsec', ''],
  ['geoip', '/security/visitor-ip', 'geoip'], ['trusted-proxies', '/security/visitor-ip', 'trusted-proxies'], ['admin-host', '/security/admin', 'admin-host'],
] as const;

export const securityRoutes: Routes = [
  ...movedPages.map(([path, target, section]): Route => ({ path, pathMatch: 'full', redirectTo: ({ queryParams }) => inject(Router).createUrlTree([target], { queryParams, ...(section ? { fragment: section } : {}) }) })),
  { path: '', loadComponent: () => import('./security-layout').then(m => m.SecurityLayoutComponent), children: [
    { path: '', pathMatch: 'full', redirectTo: 'waf' },
    { path: 'waf/protection', data: { title: message('Security settings · {title}', { title: message('WAF protection') }) }, loadComponent: () => import('./waf-catalogue').then(m => m.SecurityWafCatalogueComponent) },
    ...securityPages.map(([page, title]): Route => ({
      path: page, data: { title: message('Security settings · {title}', { title: message(title) }), page, ...(page === 'crowdsec' ? { list: 'hub' } : {}) },
      loadComponent: page === 'ips' ? () => import('./ips').then(m => m.SecurityIpsComponent) :
        page === 'crowdsec' ? () => import('./crowdsec-page').then(m => m.SecurityCrowdsecPageComponent) :
          () => import('./settings').then(m => m.SecuritySettingsComponent),
    })),
  ] },
];
