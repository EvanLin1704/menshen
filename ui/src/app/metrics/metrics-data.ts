import type { MetricsPoint } from '@npc/shared';
import type { I18nService } from '../core/i18n/i18n';

export const requestsSparkline = (points: readonly MetricsPoint[]) => points.map(point => point.samples ? point.requests : null);
export interface MetricsTotals { requests: number; s4xx: number; s5xx: number; stopped: number; bytes: number; samples: number; }
export function metricsTotals(points: readonly MetricsPoint[]): MetricsTotals {
  return points.reduce((sum, point) => ({ requests: sum.requests + point.requests, s4xx: sum.s4xx + point.s4xx, s5xx: sum.s5xx + point.s5xx, stopped: sum.stopped + point.stopped, bytes: sum.bytes + point.bytes, samples: sum.samples + point.samples }),
    { requests: 0, s4xx: 0, s5xx: 0, stopped: 0, bytes: 0, samples: 0 });
}
export function metricsHostName(i18n: I18nService, host: { displayName: string; hostId: string }): string {
  return host.displayName === `Deleted host (${host.hostId})` ? i18n.t('Deleted host ({id})', { id: host.hostId }) : host.displayName;
}
