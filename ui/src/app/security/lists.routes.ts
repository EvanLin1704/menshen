import type { Routes } from '@angular/router';
import type { TranslationKey } from '../core/i18n/i18n';

const page = (list: 'decisions' | 'allowlists' | 'alerts', title: TranslationKey, description: TranslationKey): Routes =>
  [{ path: '', data: { list, title, description }, loadComponent: () => import('./list-page').then(m => m.SecurityListPageComponent) }];

export const blocklistRoutes = page('decisions', 'Blocklist', 'Addresses that are banned or must pass the captcha. Unban them here.');
export const allowlistRoutes = page('allowlists', 'Allowlist', 'Addresses that are never banned automatically and skip the WAF.');
export const alertsRoutes = page('alerts', 'Alerts', 'What CrowdSec, the WAF and the IPS detected, with the matching rules. Exclude false positives here.');
