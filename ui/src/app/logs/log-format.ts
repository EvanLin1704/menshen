import type { TranslationKey } from '../core/i18n/i18n';
import type { HttpAccessEntry } from '@npc/shared';

export type Tone = 'neutral' | 'success' | 'warning' | 'danger' | 'info';

export function statusTone(status: number): Tone {
  if (status >= 500) return 'danger';
  if (status >= 400) return 'warning';
  if (status >= 300) return 'info';
  if (status >= 200) return 'success';
  return 'neutral';
}

export function formatDuration(ms: number, locale: string): string {
  const format = (value: number, unit: string, digits: number) =>
    new Intl.NumberFormat(locale, { style: 'unit', unit, unitDisplay: 'short', maximumFractionDigits: digits }).format(value);
  if (ms < 1000) return format(ms, 'millisecond', ms < 10 ? 1 : 0);
  if (ms < 60_000) return format(ms / 1000, 'second', 1);
  if (ms < 3_600_000) return format(ms / 60_000, 'minute', 1);
  return format(ms / 3_600_000, 'hour', 1);
}

export const hostKindLabels: Record<NonNullable<HttpAccessEntry['hostKind']>, TranslationKey> = {
  proxy: 'Proxy host', redirection: 'Redirection host', dead: '404 host', default: 'Default site', admin: 'Admin host',
};

export function streamStatusText(status: number): TranslationKey | null {
  switch (status) {
    case 200: return 'Session completed normally';
    case 400: return 'The client data could not be read';
    case 403: return 'Rejected by the stream’s access rules (allowed sources, countries or bans)';
    case 500: return 'Internal nginx error';
    case 502: return 'The upstream could not be reached';
    case 503: return 'Rejected by a connection limit';
    default: return null;
  }
}

export function hostEditorLink(entry: Pick<HttpAccessEntry, 'hostId' | 'hostKind'>): string | null {
  if (entry.hostId === null) return null;
  switch (entry.hostKind) {
    case 'proxy': return `/hosts/proxy/${entry.hostId}/edit`;
    case 'redirection': return `/hosts/redirection/${entry.hostId}/edit`;
    case 'dead': return `/hosts/404/${entry.hostId}/edit`;
    case 'default': case 'admin': case null: return null;
  }
}

export function localToIso(value: string): string {
  const time = Date.parse(value);
  return Number.isFinite(time) ? new Date(time).toISOString() : value;
}
