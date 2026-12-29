import { MetricsResponseSchema } from '@npc/shared';
import type { MetricsPoint, MetricsRange, MetricsResponse } from '@npc/shared';

export function metricsFixture(range: MetricsRange = '24h', hostId: string | null = null): MetricsResponse {
  const point = (minute: number, requests: number): MetricsPoint => ({ bucket: `2026-11-02T11:${minute}:00.000Z`, requests, s4xx: 2, s5xx: 1, stopped: 3, bytes: requests * 1024, p95Ms: 250, p95Overflow: false, samples: 1 });
  const points = [point(50, 20), point(55, 30)];
  return MetricsResponseSchema.parse({ range, hostId, from: '2026-11-01T12:00:00.000Z', to: '2026-11-02T12:00:00.000Z',
    stepSeconds: range === '1h' ? 60 : range === '24h' ? 300 : 3600, approximateP95: true, points,
    hosts: [{ hostId: 'proxy:1', displayName: 'example.test' }, { hostId: 'dead:1', displayName: 'missing.test' }],
    summaries: [{ hostId: hostId ?? 'proxy:1', displayName: hostId === 'dead:1' ? 'missing.test' : 'example.test', requests: 50, s5xx: 2, s5xxRatio: 0.04, stopped: 6, bytes: 51200, p95Ms: 250, p95Overflow: false, sparkline: points }],
  });
}
