import { MessageCatalog } from '../core/i18n/catalog';
import { I18nService, TranslatePipe, LocaleDatePipe, message } from '../core/i18n/i18n';
import { JsonPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { ChannelsSchema, EventPageSchema, EventQuerySchema, EventTypeSchema, OutboxPageSchema, OutboxQuerySchema, OutboxRowSchema, OutboxStatusSchema, SeveritySchema, z } from '@npc/shared';
import type { Channel, Event, OutboxRow } from '@npc/shared';
import { ActivatedRoute } from '@angular/router';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { zodValidator } from '../core/forms/zod-validator';
import { FormErrorsComponent, watchForm } from '../hosts/form-errors';
import { ResourcePermissions } from '../hosts/resource-state';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { DataTableComponent } from '../ui/data-table/data-table';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { PaginationComponent } from '../ui/pagination/pagination';
import { ToastService } from '../ui/toast/toast.service';
import { SectionHeaderComponent } from '../updates/section-header';
import { severityTone, ShortDatePipe, utcDate } from '../updates/presentation';
import { notificationPages } from './notifications.routes';

const text = () => new FormControl('', { nonNullable: true });
@Component({
  selector: 'app-notification-logs', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ShortDatePipe, JsonPipe, ReactiveFormsModule, FormErrorsComponent, BadgeComponent, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, PaginationComponent, SectionHeaderComponent],
  templateUrl: './logs.html', styleUrl: './logs.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NotificationLogsComponent {
  readonly i18n = inject(I18nService);
  readonly catalog = inject(MessageCatalog);
  private readonly api = inject(ApiClient); private readonly toasts = inject(ToastService);
  readonly page = inject(ActivatedRoute).snapshot.data['page'] as string;
  readonly title = message('Notifications'); readonly pagesLabel = message('Notifications pages'); readonly pages = notificationPages;
  readonly description = this.page === 'events' ? message('Everything npc raised, with its severity and how it was routed.') : message('Each message sent to a channel, with retries and errors.');
  readonly permissions = new ResourcePermissions(); readonly loading = new ActionState(); readonly state = new ActionState();
  readonly events = signal<Event[]>([]); readonly outbox = signal<OutboxRow[]>([]); readonly channels = signal<Channel[]>([]);
  readonly currentPage = signal(1); readonly perPage = 50; readonly total = signal(0);
  readonly types = EventTypeSchema.options; readonly severities = SeveritySchema.options; readonly statuses = OutboxStatusSchema.options; readonly tone = severityTone;
  readonly filters = new FormGroup({ type: text(), severity: text(), from: text(), to: text(), status: text(), channelId: text() });
  readonly filtered = signal(false);
  readonly event = signal<Event | null>(null); readonly delivery = signal<OutboxRow | null>(null);
  readonly eventDialog = viewChild.required<DialogComponent>('eventDialog'); readonly deliveryDialog = viewChild.required<DialogComponent>('deliveryDialog');
  private applied: Record<string, string> = {};
  private readonly filterSchema = z.unknown().transform((): unknown => this.queryFilters()).pipe(z.lazy(() => this.page === 'events' ? EventQuerySchema : OutboxQuerySchema));
  readonly eventSubtitle = computed(() => { const event = this.event(); if (!event) return ''; const type = this.catalog.eventType(event.type); return type === this.catalog.event(event).title ? '' : type; });
  readonly deliveryTitle = computed(() => { const row = this.delivery(); return row ? message('Delivery #{id}', { id: row.id }) : ''; });
  constructor() {
    watchForm(this.filters); this.filters.setValidators(zodValidator(this.filterSchema)); void this.load();
    if (this.page === 'delivery') {
      void this.loadChannels();
      this.filters.valueChanges.pipe(takeUntilDestroyed()).subscribe(() => this.applyFilters());
    }
  }
  private queryFilters(): Record<string, string> {
    const fields = this.filters.getRawValue(), result: Record<string, string> = {};
    if (this.page === 'events') {
      if (fields.type) result['type'] = fields.type; if (fields.severity) result['severity'] = fields.severity;
      if (fields.from) result['from'] = utcDate(fields.from)!; if (fields.to) result['to'] = utcDate(fields.to)!;
    } else { if (fields.status) result['status'] = fields.status; if (fields.channelId) result['channelId'] = fields.channelId; }
    return result;
  }
  private async loadChannels(): Promise<void> {
    try { this.channels.set((await this.api.get('/notifications/channels', ChannelsSchema)).items); }
    catch { this.state.error.set('Channel names could not be loaded. Refresh to try again.'); }
  }
  channelName(id: number): string { return this.channels().find(channel => channel.id === id)?.name ?? this.i18n.t('Channel {id}', { id }); }
  channelKind(id: number): Channel['kind'] | null { return this.channels().find(channel => channel.id === id)?.kind ?? null; }
  applyFilters(): void {
    this.filters.markAllAsTouched(); if (this.filters.invalid || this.loading.busy()) return;
    this.applied = this.queryFilters(); this.filtered.set(Object.keys(this.applied).length > 0); this.currentPage.set(1); void this.load();
  }
  clearFilters(): void { if (this.loading.busy()) return; this.filters.reset(undefined, { emitEvent: false }); this.applyFilters(); }
  paginate(page: number): void { if (!this.loading.busy()) { this.currentPage.set(page); void this.load(); } }
  refresh(): void { void this.load(); if (this.page === 'delivery') void this.loadChannels(); }
  load(): Promise<void> { return this.loading.run(async () => {
    const query = new URLSearchParams({ page: String(this.currentPage()), perPage: String(this.perPage), ...this.applied });
    if (this.page === 'events') {
      const result = await this.api.get(`/notifications/events?${query}`, EventPageSchema); this.events.set(result.items); this.total.set(result.total);
    } else {
      const result = await this.api.get(`/notifications/outbox?${query}`, OutboxPageSchema); this.outbox.set(result.items); this.total.set(result.total);
    }
  }); }
  showEvent(event: Event): void { this.event.set(event); this.eventDialog().show(); }
  showDelivery(row: OutboxRow): void { this.delivery.set(row); this.deliveryDialog().show(); }
  retry(row: OutboxRow): Promise<void> {
    if (!this.permissions.admin() || row.status === 'sent') return Promise.resolve();
    return this.state.run(async () => {
      const result = await this.api.post(`/notifications/outbox/${row.id}/retry`, OutboxRowSchema);
      this.outbox.update(items => items.map(item => item.id === row.id ? result : item));
      if (this.delivery()?.id === row.id) this.delivery.set(result);
      this.toasts.show(message('Delivery #{id} is queued for another attempt.', { id: row.id }), 'success'); await this.load();
    });
  }
}
