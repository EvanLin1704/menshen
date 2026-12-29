import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, effect, inject, untracked } from '@angular/core';
import { ActivatedRoute, RouterLink, RouterOutlet } from '@angular/router';
import { AccessListSchema, DeleteMutationResponseSchema, healthErrorText, mutationResponseSchema } from '@npc/shared';
import type { ApplyResult } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { DataTableComponent } from '../ui/data-table/data-table';
import { IconComponent } from '../ui/icon/icon';
import type { IconName } from '../ui/icon/icon-names';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { PaginationComponent } from '../ui/pagination/pagination';
import { ConfirmService } from '../ui/confirm/confirm';
import { HostChanges } from './host-changes';
import { HostHealth } from './host-health';
import type { HealthView } from './host-health';
import { destination, hostDefinition, hostLabel } from './host-model';
import type { Host, HostKind } from './host-model';
import { fetchAll, LocalTable, ResourcePermissions, ResourceState } from './resource-state';

const copy: Record<HostKind, { description: TranslationKey; create: TranslationKey; icon: IconName }> = {
  proxy: { description: 'Forward requests for your domains to services on your network.', create: 'Add proxy host', icon: 'globe' },
  redirection: { description: 'Send visitors of a domain to another address.', create: 'Add redirection host', icon: 'arrow-right-left' },
  '404': { description: 'Answer a domain with a 404 page, for parked or retired domains.', create: 'Add 404 host', icon: 'circle-off' },
  streams: { description: 'Forward raw TCP or UDP ports to another host.', create: 'Add stream', icon: 'waypoints' },
};

@Component({
  selector: 'app-host-list', standalone: true,
  imports: [TranslatePipe, RouterLink, RouterOutlet, ApplyResultComponent, BadgeComponent, ButtonComponent, DataTableComponent, IconComponent, PageHeaderComponent, PaginationComponent],
  templateUrl: './host-list.html', styleUrl: './host-list.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class HostListComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient);
  private readonly confirm = inject(ConfirmService);
  private readonly changes = inject(HostChanges);
  readonly kind = inject(ActivatedRoute).snapshot.data['kind'] as HostKind;
  readonly definition = hostDefinition(this.kind);
  readonly description = computed(() => copy[this.kind].description);
  readonly createLabel = computed(() => copy[this.kind].create);
  readonly emptyIcon = computed(() => copy[this.kind].icon);
  readonly permissions = new ResourcePermissions();
  readonly table = new LocalTable<Host>(host => `${hostLabel(host)} ${destination(host)} ${this.accessName(host)}`);
  readonly loading = new ActionState(); readonly state = new ResourceState(); readonly health = new HostHealth(this.kind);
  readonly failedApply = computed((): ApplyResult | null => { const apply = this.state.apply(); return apply && (apply.status === 'failed' || apply.status === 'rolled_back') ? apply : null; });
  readonly label = (host: Host) => hostLabel(host, this.i18n.language()); readonly destination = (host: Host) => destination(host, this.i18n.language());
  private accessLists = new Map<number, string>();
  private readonly createdAt = Date.now();
  constructor() {
    void this.load();
    effect(() => {
      const change = this.changes.last();
      if (!change || change.kind !== this.kind || change.at < this.createdAt) return;
      untracked(() => {
        const items = this.table.items(), exists = items.some(item => item.id === change.host.id);
        this.table.replace(exists ? items.map(item => item.id === change.host.id ? change.host : item) : [change.host, ...items]);
        void this.health.refresh();
      });
    });
  }
  load(): Promise<void> { void this.health.refresh(); return this.loading.run(async () => {
    const [items, lists] = await Promise.all([fetchAll(this.api, this.definition.path, this.definition.schema), this.kind === 'proxy' ? fetchAll(this.api, '/access-lists', AccessListSchema) : Promise.resolve([])]);
    this.accessLists = new Map(lists.map(list => [list.id, list.name])); this.table.replace(items);
  }); }
  primary(host: Host): string { return 'domainNames' in host ? host.domainNames[0] ?? '' : this.i18n.t('Port {port}', { port: host.incomingPort }); }
  more(host: Host): string { return 'domainNames' in host && host.domainNames.length > 1 ? this.i18n.t('+{count} more: {names}', { count: host.domainNames.length - 1, names: host.domainNames.slice(1, 4).join(', ') + (host.domainNames.length > 4 ? '…' : '') }) : ''; }
  hasAllowedSources(host: Host): boolean { return 'allowedSources' in host && host.allowedSources.length > 0; }
  hasCountryRule(host: Host): boolean { return 'allowedSources' in host && 'geoMode' in host && host.geoMode !== 'off'; }
  bansOff(host: Host): boolean { return 'crowdsecBans' in host && !host.crowdsecBans; }
  protocols(host: Host): string { return 'tcpForwarding' in host ? [host.tcpForwarding ? 'TCP' : '', host.udpForwarding ? 'UDP' : ''].filter(Boolean).join(' / ') : ''; }
  accessName(host: Host): string { return 'accessListId' in host && host.accessListId ? this.accessLists.get(host.accessListId) ?? `#${host.accessListId}` : this.i18n.t('Public'); }
  tls(host: Host): boolean { return 'certificateId' in host && host.certificateId !== null; }
  http3(host: Host): boolean { return 'http3' in host && host.http3; }
  healthReason(health: HealthView): string { return health.error ? healthErrorText(health.error, health.httpStatus, this.i18n.language()) : ''; }
  healthSince(health: HealthView): string { return health.since ? this.i18n.t('Since {time}', { time: this.i18n.date(health.since, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) }) : ''; }
  healthTitle(health: HealthView): string | null { return health.state === 'up' && health.since ? this.i18n.t('Healthy since {time}', { time: this.i18n.date(health.since) }) : null; }
  toggle(host: Host): Promise<void> { return this.state.run(async () => {
    const result = await this.api.post(`${this.definition.path}/${host.id}/${host.enabled ? 'disable' : 'enable'}`, mutationResponseSchema(this.definition.schema));
    this.state.report(result.apply); this.table.replace(this.table.items().map(item => item.id === host.id ? result.item : item));
    void this.health.refresh();
  }); }
  async remove(host: Host): Promise<void> {
    if (!await this.confirm.ask({ title: 'Delete host', message: message('Delete {name}?', { name: hostLabel(host) }), confirmLabel: 'Delete host' })) return;
    await this.state.run(async () => {
      const result = await this.api.delete(`${this.definition.path}/${host.id}`, DeleteMutationResponseSchema);
      this.state.report(result.apply); this.table.replace(this.table.items().filter(item => item.id !== host.id));
    });
  }
}
