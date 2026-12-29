import { I18nService, LocaleDatePipe, TranslatePipe, message } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { JsonPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { AccessLogPageSchema, AccessLogQuerySchema, DeadHostSchema, ProxyHostSchema, RedirectionHostSchema, SettingsMutationResponseSchema, StreamSchema, z } from '@npc/shared';
import type { AccessLogKind, AccessLogPage, ApplyResult, HttpAccessEntry, LogsSettings, StreamAccessEntry } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { fieldError, zodValidator } from '../core/forms/zod-validator';
import { watchForm } from '../hosts/form-errors';
import { destination, hostLabel } from '../hosts/host-model';
import { fetchAll, ResourcePermissions, ResourceState } from '../hosts/resource-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { formatBytes } from '../ui/chart/chart';
import { DataTableComponent } from '../ui/data-table/data-table';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { TabsComponent } from '../ui/tabs/tabs';
import type { TabItem } from '../ui/tabs/tabs';
import { LogSettingsComponent } from './log-settings';
import { formatDuration, hostEditorLink, hostKindLabels, localToIso, statusTone, streamStatusText } from './log-format';

export interface LogFilters { kind: AccessLogKind; from: string; to: string; ip: string; target: string; status: string; code: number | null; q: string; stopped: boolean; }
interface Option { readonly value: string; readonly label: string; }
interface OptionGroup { readonly label: TranslationKey; readonly options: readonly Option[]; }
type Selected = { readonly kind: 'http'; readonly entry: HttpAccessEntry } | { readonly kind: 'stream'; readonly entry: StreamAccessEntry };

const statusClasses = ['2xx', '3xx', '4xx', '5xx'] as const;
const statusLabels: Record<typeof statusClasses[number], TranslationKey> = { '2xx': '2xx success', '3xx': '3xx redirect', '4xx': '4xx client error', '5xx': '5xx server error' };

export function logQuery(value: LogFilters): Record<string, string> {
  const [type, id] = value.target.split(':');
  const status = value.status === 'code' ? (value.code === null ? '' : String(value.code)) : value.status;
  const entries: [string, string][] = [['kind', value.kind]];
  if (value.from) entries.push(['from', localToIso(value.from)]);
  if (value.to) entries.push(['to', localToIso(value.to)]);
  if (value.ip.trim()) entries.push(['ip', value.ip.trim()]);
  if (id && value.kind === 'stream' && type === 'stream') entries.push(['streamId', id]);
  if (id && value.kind === 'http' && type !== 'stream') { entries.push(['hostId', id]); if (type === 'proxy' || type === 'redirection' || type === 'dead') entries.push(['hostKind', type]); }
  if (value.status) entries.push(['status', status]);
  if (value.kind === 'http' && value.stopped) entries.push(['stopped', 'true']);
  if (value.q.trim()) entries.push(['q', value.q.trim()]);
  return Object.fromEntries(entries);
}
export const logFormSchema = z.object({
  kind: z.enum(['http', 'stream']), from: z.string(), to: z.string(), ip: z.string(), target: z.string(), status: z.string(), code: z.number().nullable(), q: z.string(), stopped: z.boolean(),
}).transform((value): unknown => logQuery(value)).pipe(AccessLogQuerySchema);
const emptyFilters: LogFilters = { kind: 'http', from: '', to: '', ip: '', target: '', status: '', code: null, q: '', stopped: false };

@Component({
  selector: 'app-logs', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, JsonPipe, ReactiveFormsModule, RouterLink, ApplyResultComponent, BadgeComponent, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, PageHeaderComponent, TabsComponent, LogSettingsComponent],
  templateUrl: './logs.html', styleUrl: './logs.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class LogsComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient);
  private readonly route = inject(ActivatedRoute);
  readonly permissions = new ResourcePermissions();
  readonly heading = { title: 'Access log', description: 'Every request to your websites and every TCP/UDP stream session, newest first. New entries appear within about 5 seconds.' } as const satisfies Record<string, TranslationKey>;
  readonly tabs: readonly TabItem[] = [{ id: 'http', label: 'HTTP requests' }, { id: 'stream', label: 'TCP/UDP streams' }];
  readonly statusClasses = statusClasses; readonly statusLabels = statusLabels; readonly hostKindLabels = hostKindLabels;
  readonly tabsLabel = message('Log type');
  readonly errorFor = fieldError; readonly tone = statusTone; readonly streamStatus = streamStatusText;
  readonly limit = 100;

  readonly kind = signal<AccessLogKind>('http');
  readonly busy = signal(false); readonly error = signal('');
  readonly meta = signal<AccessLogPage | null>(null);
  readonly http = signal<HttpAccessEntry[]>([]); readonly streams = signal<StreamAccessEntry[]>([]);
  readonly filtered = signal(false);
  readonly moreFilters = signal(false);
  readonly count = computed(() => this.kind() === 'http' ? this.http().length : this.streams().length);
  readonly budgetHit = computed(() => { const page = this.meta(); return !!page && page.truncated && page.nextCursor !== null && page.items.length < this.limit; });
  readonly emptyMessage = computed((): TranslationKey => {
    if (this.busy()) return 'Loading…';
    if (this.meta()?.nextCursor) return 'No matches in the part searched so far.';
    if (this.filtered()) return 'No matching entries.';
    return this.kind() === 'http' ? 'No requests recorded yet.' : 'No stream sessions recorded yet.';
  });
  readonly emptyHint = computed((): TranslationKey | '' => {
    if (this.busy()) return '';
    if (this.meta()?.nextCursor) return 'Continue the search to look at older records.';
    if (this.filtered()) return '';
    return this.kind() === 'http' ? 'nginx writes records about every 5 seconds; refresh after visiting a website.' : 'A stream session is recorded when its connection closes (UDP: after the idle timeout).';
  });
  readonly selected = signal<Selected | null>(null);
  readonly enabling = new ResourceState();
  readonly failedEnable = computed((): ApplyResult | null => { const apply = this.enabling.apply(); return apply && (apply.status === 'failed' || apply.status === 'rolled_back') ? apply : null; });

  readonly hostGroups = signal<readonly OptionGroup[]>([]); readonly streamOptions = signal<readonly Option[]>([]);
  private readonly names = signal<ReadonlyMap<string, string>>(new Map());

  readonly detail = viewChild.required<DialogComponent>('detail');
  readonly settings = viewChild.required<LogSettingsComponent>('settings');
  readonly detailTitle = computed(() => message(this.selected()?.kind === 'stream' ? 'Stream session details' : 'Request details'));
  readonly form = new FormGroup({
    kind: new FormControl<AccessLogKind>('http', { nonNullable: true }),
    from: new FormControl('', { nonNullable: true }), to: new FormControl('', { nonNullable: true }),
    ip: new FormControl('', { nonNullable: true }), target: new FormControl('', { nonNullable: true }),
    status: new FormControl('', { nonNullable: true }), code: new FormControl<number | null>(null),
    q: new FormControl('', { nonNullable: true }), stopped: new FormControl(false, { nonNullable: true }),
  }, { validators: zodValidator(logFormSchema) });

  private applied: Record<string, string> = { kind: 'http' };
  private appliedHostKind: string | null = null;
  private request = 0;

  constructor() {
    watchForm(this.form);
    void this.loadNames();
    const params = this.route.snapshot.queryParamMap;
    const kind: AccessLogKind = params?.get('kind') === 'stream' ? 'stream' : 'http';
    const host = params?.get('host'), stream = params?.get('stream'), status = params?.get('status') ?? '';
    const initial: LogFilters = {
      ...emptyFilters, kind, ip: params?.get('ip') ?? '', q: params?.get('q') ?? '', stopped: kind === 'http' && params?.get('stopped') === 'true',
      target: kind === 'http' && host && /^(proxy|redirection|dead):[1-9][0-9]*$/.test(host) ? host : kind === 'stream' && stream && /^[1-9][0-9]*$/.test(stream) ? `stream:${stream}` : '',
      ...(statusClasses.some(value => value === status) ? { status } : /^[1-5][0-9]{2}$/.test(status) ? { status: 'code', code: Number(status) } : {}),
    };
    this.kind.set(kind); this.form.reset(initial);
    this.moreFilters.set(!!(initial.ip || initial.status || initial.stopped));
    if (JSON.stringify(initial) === JSON.stringify({ ...emptyFilters, kind })) void this.load();
    else void this.filter();
  }

  selectKind(value: string): void {
    const kind: AccessLogKind = value === 'stream' ? 'stream' : 'http';
    if (kind === this.kind()) return;
    this.kind.set(kind); this.form.patchValue({ kind, target: '', stopped: false, q: '' });
    this.applied = Object.fromEntries([...Object.entries(this.applied).filter(([key]) => !['kind', 'hostId', 'streamId', 'stopped', 'q'].includes(key)), ['kind', kind]]);
    this.appliedHostKind = null; this.filtered.set(Object.keys(this.applied).length > 1);
    void this.load();
  }
  filter(): Promise<void> {
    this.form.markAllAsTouched();
    if (this.form.invalid) { this.moreFilters.set(true); return Promise.resolve(); }
    const value = this.form.getRawValue();
    this.applied = logQuery(value);
    this.appliedHostKind = value.kind === 'http' && this.applied['hostId'] ? value.target.split(':')[0] ?? null : null;
    this.filtered.set(Object.keys(this.applied).length > 1);
    return this.load();
  }
  clear(): Promise<void> { this.form.reset({ ...emptyFilters, kind: this.kind() }); return this.filter(); }
  filterIp(ip: string): Promise<void> {
    this.detail().close();
    this.form.patchValue({ ip }); this.form.controls.ip.markAsDirty(); this.moreFilters.set(true);
    return this.filter();
  }

  async load(append = false): Promise<void> {
    const cursor = append ? this.meta()?.nextCursor ?? null : null;
    if (append && !cursor) return;
    const request = ++this.request;
    this.busy.set(true); this.error.set('');
    try {
      const params = new URLSearchParams({ ...this.applied, limit: String(this.limit), ...(cursor ? { cursor } : {}) });
      const page = await this.api.get(`/logs/access?${params}`, AccessLogPageSchema);
      if (request !== this.request) return;
      this.meta.set(page);
      if (page.kind === 'http') {
        const items = this.appliedHostKind ? page.items.filter(item => item.hostKind === this.appliedHostKind) : page.items;
        this.http.set(append ? [...this.http(), ...items] : items); if (!append) this.streams.set([]);
      } else {
        this.streams.set(append ? [...this.streams(), ...page.items] : page.items); if (!append) this.http.set([]);
      }
    } catch (error) {
      if (request === this.request) this.error.set(error instanceof Error ? error.message : 'The operation failed.');
    } finally { if (request === this.request) this.busy.set(false); }
  }
  refresh(): Promise<void> { return this.load(); }

  openHttp(entry: HttpAccessEntry): void { this.selected.set({ kind: 'http', entry }); this.detail().show(); }
  openStream(entry: StreamAccessEntry): void { this.selected.set({ kind: 'stream', entry }); this.detail().show(); }
  openSettings(): void { void this.settings().open(); }
  settingsSaved(settings: LogsSettings): void {
    const page = this.meta();
    if (page) this.meta.set({ ...page, enabled: settings.enabled, retentionDays: settings.retentionDays });
    void this.load();
  }
  enable(): Promise<void> {
    return this.enabling.run(async () => {
      const result = await this.api.patch('/settings', SettingsMutationResponseSchema, { logs: { enabled: true } });
      this.enabling.report(result.apply); this.settingsSaved(result.item.logs);
    });
  }

  private async loadNames(): Promise<void> {
    const [proxy, redirection, dead, streams] = await Promise.allSettled([
      fetchAll(this.api, '/proxy-hosts', ProxyHostSchema), fetchAll(this.api, '/redirection-hosts', RedirectionHostSchema),
      fetchAll(this.api, '/dead-hosts', DeadHostSchema), fetchAll(this.api, '/streams', StreamSchema),
    ]);
    const names = new Map<string, string>();
    const group = (label: TranslationKey, kind: string, result: PromiseSettledResult<{ id: number; domainNames: string[] }[]>): OptionGroup => {
      const hosts = result.status === 'fulfilled' ? result.value : [];
      const options = hosts.map(host => {
        const name = (host.domainNames[0] ?? `#${host.id}`) + (host.domainNames.length > 1 ? ` +${host.domainNames.length - 1}` : '');
        names.set(`${kind}:${host.id}`, name); return { value: `${kind}:${host.id}`, label: name };
      }).sort((a, b) => a.label.localeCompare(b.label));
      return { label, options };
    };
    this.hostGroups.set([group('Proxy hosts', 'proxy', proxy), group('Redirection hosts', 'redirection', redirection), group('404 hosts', 'dead', dead)].filter(item => item.options.length > 0));
    const streamList = streams.status === 'fulfilled' ? [...streams.value].sort((a, b) => a.incomingPort - b.incomingPort) : [];
    this.streamOptions.set(streamList.map(stream => {
      names.set(`stream:${stream.id}`, hostLabel(stream, this.i18n.language()));
      return { value: `stream:${stream.id}`, label: `${hostLabel(stream, this.i18n.language())} → ${destination(stream, this.i18n.language())}` };
    }));
    this.names.set(names);
  }

  siteName(entry: HttpAccessEntry): string {
    return entry.host || (entry.hostId !== null && entry.hostKind ? this.names().get(`${entry.hostKind}:${entry.hostId}`) : undefined) || '—';
  }
  configuredName(entry: HttpAccessEntry): string | null {
    const name = entry.hostId !== null && entry.hostKind ? this.names().get(`${entry.hostKind}:${entry.hostId}`) ?? null : null;
    return name && name !== entry.host ? name : null;
  }
  streamName(entry: StreamAccessEntry): string {
    return (entry.streamId !== null ? this.names().get(`stream:${entry.streamId}`) : undefined) ?? this.i18n.t('Port {port}', { port: entry.listenPort });
  }
  hostLink(entry: HttpAccessEntry): string | null { return this.permissions.writable() ? hostEditorLink(entry) : null; }
  streamLink(entry: StreamAccessEntry): string | null { return this.permissions.writable() && entry.streamId !== null ? `/hosts/streams/${entry.streamId}/edit` : null; }
  countryName(code: string | null): string {
    if (code === null) return this.i18n.t('Country unknown');
    try { return new Intl.DisplayNames([this.i18n.locale()], { type: 'region' }).of(code) ?? code; } catch { return code; }
  }
  bytes(value: number): string { return formatBytes(value, this.i18n.locale()); }
  duration(ms: number): string { return formatDuration(ms, this.i18n.locale()); }
  relative(value: string): string { return this.i18n.relative(value); }
  time(value: string): string | null { return this.i18n.date(value, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }); }
  stop(event: Event): void { event.stopPropagation(); }
}
