import type { TranslationKey } from '../core/i18n/i18n';
import type { Role } from '@npc/shared';
import { hasRole } from '../core/api/session.store';
import type { IconName } from '../ui/icon/icon-names';
export type NavigationGroup = 'WORKSPACE' | 'HOSTS' | 'PROTECTION' | 'SYSTEM';
export interface NavigationEntry { label: TranslationKey; path: string; icon: IconName; minimum: Role; group: NavigationGroup; }
const entries: readonly NavigationEntry[] = [
  { label: 'Dashboard', path: '/dashboard', icon: 'layout-dashboard', minimum: 'viewer', group: 'WORKSPACE' },
  { label: 'Metrics', path: '/metrics', icon: 'activity', minimum: 'viewer', group: 'WORKSPACE' },
  { label: 'Access log', path: '/logs', icon: 'list', minimum: 'viewer', group: 'WORKSPACE' },
  { label: 'Proxy hosts', path: '/hosts/proxy', icon: 'globe', minimum: 'viewer', group: 'HOSTS' },
  { label: 'Redirection hosts', path: '/hosts/redirection', icon: 'arrow-right-left', minimum: 'viewer', group: 'HOSTS' },
  { label: '404 hosts', path: '/hosts/404', icon: 'circle-off', minimum: 'viewer', group: 'HOSTS' },
  { label: 'Streams', path: '/hosts/streams', icon: 'waypoints', minimum: 'viewer', group: 'HOSTS' },
  { label: 'Blocklist', path: '/blocklist', icon: 'ban', minimum: 'viewer', group: 'PROTECTION' },
  { label: 'Allowlist', path: '/allowlist', icon: 'circle-check', minimum: 'viewer', group: 'PROTECTION' },
  { label: 'Alerts', path: '/alerts', icon: 'shield-alert', minimum: 'viewer', group: 'PROTECTION' },
  { label: 'Access lists', path: '/access-lists', icon: 'lock-keyhole', minimum: 'viewer', group: 'PROTECTION' },
  { label: 'Certificates', path: '/certificates', icon: 'shield-check', minimum: 'viewer', group: 'PROTECTION' },
  { label: 'Security settings', path: '/security', icon: 'shield', minimum: 'viewer', group: 'PROTECTION' },
  { label: 'Updates', path: '/updates', icon: 'refresh-cw', minimum: 'viewer', group: 'SYSTEM' },
  { label: 'Notifications', path: '/notifications', icon: 'bell', minimum: 'viewer', group: 'SYSTEM' },
  { label: 'Users', path: '/users', icon: 'users', minimum: 'admin', group: 'SYSTEM' },
  { label: 'Audit', path: '/audit', icon: 'history', minimum: 'viewer', group: 'SYSTEM' },
  { label: 'AI assistant', path: '/ai-assistant', icon: 'bot', minimum: 'admin', group: 'SYSTEM' },
  { label: 'Settings', path: '/settings', icon: 'settings', minimum: 'admin', group: 'SYSTEM' },
  { label: 'Backup', path: '/settings/backup', icon: 'archive', minimum: 'admin', group: 'SYSTEM' },
];
export function navigationFor(role: Role | null): readonly NavigationEntry[] { return entries.filter(entry => hasRole(role, entry.minimum)); }
