import { I18nService, TranslatePipe, message } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { RouterLink } from '@angular/router';
import { CertificateSchema, MetricsResponseSchema, NginxStatusSchema, ProxyHostSchema, SecurityStatusSchema } from '@npc/shared';
import type { Certificate, MetricsPoint } from '@npc/shared';
import { ApiClient } from '../../core/api/api-client';
import { SessionStore, hasRole } from '../../core/api/session.store';
import { HealthService } from '../../services/health.service';
import { fetchAll } from '../../hosts/resource-state';
import { metricsHostName, metricsTotals } from '../../metrics/metrics-data';
import { ButtonComponent } from '../../ui/button/button';
import { CardComponent } from '../../ui/card/card';
import { DialogComponent } from '../../ui/dialog/dialog';
import { IconComponent } from '../../ui/icon/icon';
import { PageHeaderComponent } from '../../ui/page-header/page-header';
import { SparklineComponent } from '../../ui/chart/sparkline';
import { SecurityLiveMapComponent } from '../../security/live-map';
import { Source } from './source';
import { SecurityCardComponent } from './security-card';
import { NginxCardComponent } from './nginx-card';
import { BusiestHostsCardComponent } from './busiest-hosts-card';
import type { BusiestHost } from './busiest-hosts-card';
import { UpdatesCardComponent } from './updates-card';
import { NotificationsCardComponent } from './notifications-card';

export function daysLeft(certificate: Certificate, now = Date.now()): number | null {
  return certificate.notAfter === null ? null : Math.ceil((Date.parse(certificate.notAfter) - now) / 86_400_000);
}
export function hourlyRequests(points: readonly MetricsPoint[], stepSeconds: number): (number | null)[] {
  const size = Math.max(1, Math.round(3600 / stepSeconds)), result: (number | null)[] = [];
  for (let start = 0; start < points.length; start += size) {
    const chunk = points.slice(start, start + size);
    result.push(chunk.some(point => point.samples > 0) ? chunk.reduce((sum, point) => sum + point.requests, 0) : null);
  }
  return result;
}
export const EXPIRY_WINDOW_DAYS = 30;

@Component({
  selector: 'app-dashboard', standalone: true,
  imports: [TranslatePipe, RouterLink, ButtonComponent, CardComponent, DialogComponent, IconComponent, PageHeaderComponent, SparklineComponent, SecurityLiveMapComponent, SecurityCardComponent, NginxCardComponent, BusiestHostsCardComponent, UpdatesCardComponent, NotificationsCardComponent],
  templateUrl: './dashboard.html', styleUrls: ['./dashboard.css', './cards.css'], changeDetection: ChangeDetectionStrategy.OnPush,
})
export class DashboardComponent {
  readonly i18n = inject(I18nService);
  readonly health = inject(HealthService); private readonly api = inject(ApiClient);
  readonly header = { title: message('Dashboard'), description: message('Traffic, nginx, security and updates of this instance at a glance.') };
  readonly nginx = new Source(() => this.api.get('/nginx/status', NginxStatusSchema));
  readonly metrics = new Source(() => this.api.get('/metrics?range=24h', MetricsResponseSchema));
  readonly hosts = new Source(() => fetchAll(this.api, '/proxy-hosts', ProxyHostSchema));
  readonly certificates = new Source(() => fetchAll(this.api, '/certificates', CertificateSchema));
  readonly security = new Source(() => this.api.get('/security/status', SecurityStatusSchema));
  private readonly updatesCard = viewChild(UpdatesCardComponent); private readonly notificationsCard = viewChild(NotificationsCardComponent);
  private readonly session = inject(SessionStore);
  readonly admin = computed(() => hasRole(this.session.role(), 'admin'));
  readonly refreshedAt = signal<string | null>(null);
  readonly busy = computed(() => this.health.state().status === 'loading' || [this.nginx, this.metrics, this.hosts, this.certificates, this.security].some(source => source.busy()));

  readonly totals = computed(() => { const data = this.metrics.value(); return data ? metricsTotals(data.points) : null; });
  readonly trend = computed(() => { const data = this.metrics.value(); return data ? hourlyRequests(data.points, data.stepSeconds) : []; });
  readonly busiest = computed((): BusiestHost[] => {
    const hosts = (this.metrics.value()?.summaries ?? []).filter(host => host.requests > 0).sort((a, b) => b.requests - a.requests).slice(0, 5);
    const top = hosts[0]?.requests ?? 1;
    return hosts.map(host => ({ id: host.hostId, name: metricsHostName(this.i18n, host), requests: host.requests, share: Math.max(2, Math.round(host.requests / top * 100)) }));
  });
  readonly enabledHosts = computed(() => this.hosts.value()?.filter(host => host.enabled).length ?? 0);
  readonly expiry = computed(() => {
    const certificates = this.certificates.value();
    if (!certificates) return null;
    const dated = certificates.map(certificate => daysLeft(certificate)).filter((days): days is number => days !== null);
    const soon = dated.filter(days => days <= EXPIRY_WINDOW_DAYS);
    return { total: certificates.length, soon: soon.length, expired: soon.filter(days => days <= 0).length, next: dated.length ? Math.min(...dated) : null };
  });

  constructor() { void this.refresh(true); }
  async refresh(initial = false): Promise<void> {
    await Promise.all([
      this.health.refresh(), this.nginx.load(), this.metrics.load(), this.hosts.load(), this.certificates.load(), this.security.load(),
      ...(initial ? [] : [this.updatesCard()?.load(), this.notificationsCard()?.load()]),
    ]);
    this.refreshedAt.set(new Date().toISOString());
  }
  share(part: number, total: number): string { return this.i18n.number(total ? part / total : 0, { style: 'percent', maximumFractionDigits: 1 }); }
  compact(value: number): string { return this.i18n.number(value, value >= 100_000 ? { notation: 'compact', maximumFractionDigits: 1 } : {}); }
  clock(value: string): string { return this.i18n.date(value, { hour: '2-digit', minute: '2-digit', second: '2-digit' }) ?? ''; }
  uptime(seconds: number): string {
    const total = Math.floor(seconds), days = Math.floor(total / 86_400), hours = Math.floor(total % 86_400 / 3600), minutes = Math.floor(total % 3600 / 60);
    if (days) return this.i18n.t('{days} d {hours} h', { days: this.i18n.number(days), hours });
    if (hours) return this.i18n.t('{hours} h {minutes} min', { hours, minutes });
    if (minutes) return this.i18n.t('{minutes} min', { minutes });
    return this.i18n.t('{value1} seconds', { value1: total });
  }
}
