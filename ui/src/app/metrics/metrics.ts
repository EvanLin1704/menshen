import type { TranslationKey } from '../core/i18n/i18n';
import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
/* eslint-disable security/detect-object-injection -- The chart field key is a fixed union of metric properties. */
import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { MetricsRangeSchema, MetricsResponseSchema } from '@npc/shared';
import type { MetricsRange, MetricsResponse } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ButtonComponent } from '../ui/button/button';
import { ChartComponent, formatBytes } from '../ui/chart/chart';
import type { ChartSeries } from '../ui/chart/chart';
import { DataTableComponent } from '../ui/data-table/data-table';
import { IconComponent } from '../ui/icon/icon';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { SparklineComponent } from '../ui/chart/sparkline';
import { metricsHostName, metricsTotals, requestsSparkline } from './metrics-data';

@Component({
  selector: 'app-metrics', standalone: true, imports: [TranslatePipe, ButtonComponent, ChartComponent, DataTableComponent, IconComponent, PageHeaderComponent, SparklineComponent],
  templateUrl: './metrics.html', styleUrl: './metrics.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class MetricsComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); private request = 0;
  readonly ranges = MetricsRangeSchema.options; readonly range = signal<MetricsRange>('24h'); readonly hostId = signal('');
  readonly data = signal<MetricsResponse | null>(null); readonly hosts = signal<MetricsResponse['hosts']>([]);
  readonly loading = signal(false); readonly error = signal('');
  readonly times = computed(() => this.data()?.points.map(point => point.bucket) ?? []);
  readonly totals = computed(() => metricsTotals(this.data()?.points ?? []));
  readonly activeHosts = computed(() => this.data()?.summaries.filter(host => host.requests > 0).length ?? 0);
  readonly header = { title: message('Traffic metrics'), description: message('Traffic and bouncer activity, sampled every minute.') };
  readonly charts = computed(() => {
    const points = this.data()?.points ?? [];
    const line = (key: 'requests' | 's4xx' | 's5xx' | 'stopped' | 'p95Ms' | 'bytes', label: TranslationKey, slot: 1 | 2 | 3): ChartSeries => ({
      key, label, slot, values: points.map(point => point.samples ? point[key] : null),
      ...(key === 'p95Ms' ? { overflow: points.map(point => point.p95Overflow) } : {}),
    });
    return [
      { title: 'Requests', unit: '', series: [line('requests', 'Requests', 1)] },
      { title: 'Errors and blocked', unit: '', series: [line('s4xx', '4xx', 1), line('s5xx', '5xx', 2), line('stopped', 'Stopped', 3)] },
      { title: 'Response time p95 (≈, ms)', unit: 'ms', series: [line('p95Ms', '≈ p95', 1)] },
      { title: 'Bytes sent', unit: 'B', series: [line('bytes', 'Bytes', 1)] },
    ];
  });
  readonly period = computed(() => {
    const data = this.data();
    if (!data) return '';
    const format = (value: string) => this.i18n.date(value, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) ?? '';
    return `${format(data.from)} – ${format(data.to)}`;
  });
  hostName(host: { displayName: string; hostId: string }): string { return metricsHostName(this.i18n, host); }
  share(part: number, total: number): string { return this.i18n.number(total ? part / total : 0, { style: 'percent', maximumFractionDigits: 1 }); }
  bytes(value: number): string { return formatBytes(value, this.i18n.locale()); }
  readonly sparkline = requestsSparkline;
  constructor() { void this.load(); }
  async load(): Promise<void> {
    const request = ++this.request;
    this.loading.set(true); this.error.set('');
    try {
      const value = await this.api.get(`/metrics?range=${this.range()}${this.hostId() ? '&hostId=' + encodeURIComponent(this.hostId()) : ''}`, MetricsResponseSchema);
      if (request === this.request) { this.data.set(value); this.hosts.set(value.hosts); }
    } catch (error) { if (request === this.request) { this.data.set(null); this.error.set(error instanceof Error ? error.message : 'Metrics could not be loaded.'); } }
    finally { if (request === this.request) this.loading.set(false); }
  }
  changeRange(value: string): void { this.range.set(MetricsRangeSchema.parse(value)); void this.load(); }
  changeHost(value: string): void { this.hostId.set(value); void this.load(); }
}
