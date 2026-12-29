import { MessageCatalog } from '../core/i18n/catalog';
import { I18nService, TranslatePipe, message, LocaleDatePipe } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, signal, viewChild } from '@angular/core';
import { ChannelsSchema, ChannelSchema, ChannelTestResultSchema, EventTypeSchema, NotificationsStatusSchema, OutboxPageSchema, SeveritySchema, SettingsSchema } from '@npc/shared';
import type { Channel, ChannelTestResult, NotificationsStatus, OutboxRow, Severity } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { ResourcePermissions } from '../hosts/resource-state';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DataTableComponent } from '../ui/data-table/data-table';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { SectionHeaderComponent } from '../updates/section-header';
import { bySeverity, severityTone, ShortDatePipe, statusClass } from '../updates/presentation';
import { ChannelEditorComponent, quietTime } from './channel-editor';
import { channelKindLabel } from './labels';
import { notificationPages } from './notifications.routes';

@Component({
  selector: 'app-notification-channels', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ShortDatePipe, BadgeComponent, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, ChannelEditorComponent, SectionHeaderComponent],
  templateUrl: './channels.html', styleUrl: './channels.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ChannelsComponent {
  readonly i18n = inject(I18nService);
  readonly catalog = inject(MessageCatalog);
  private readonly api = inject(ApiClient); private readonly confirm = inject(ConfirmService); readonly permissions = new ResourcePermissions();
  readonly title = message('Notifications'); readonly pagesLabel = message('Notifications pages'); readonly pages = notificationPages;
  readonly description = message('Telegram chats and email recipients that receive alerts from npc.');
  readonly loading = new ActionState(); readonly state = new ActionState(); readonly channels = signal<Channel[]>([]);
  readonly status = signal<NotificationsStatus | null>(null);
  readonly deliveries = signal<Record<number, OutboxRow | null>>({});
  readonly defaultThreshold = signal<Severity>('high');
  readonly lastTest = signal<{ readonly name: string; readonly result: ChannelTestResult } | null>(null); readonly testing = signal<string | null>(null);
  readonly detail = signal<Channel | null>(null); readonly detailDialog = viewChild.required<DialogComponent>('detailDialog');
  readonly editor = viewChild.required(ChannelEditorComponent); readonly quietTime = quietTime;
  readonly eventTypes = EventTypeSchema.options; readonly severities = SeveritySchema.options; readonly tone = severityTone; readonly statusClass = statusClass; readonly kindLabel = channelKindLabel;
  constructor() { void this.load(); }
  load(): Promise<void> { return this.loading.run(async () => {
    const results = await Promise.allSettled([
      this.api.get('/notifications/channels', ChannelsSchema).then(async result => { this.channels.set(result.items); await this.loadDeliveries(result.items); }),
      this.api.get('/settings', SettingsSchema).then(result => this.defaultThreshold.set(result.notifications.defaultThreshold)),
      this.api.get('/notifications/status', NotificationsStatusSchema).then(result => this.status.set(result), () => this.status.set(null)),
    ]);
    if (results.some(result => result.status === 'rejected')) this.loading.error.set('Some channel data could not be loaded. Refresh to try again.');
  }); }
  private async loadDeliveries(channels: readonly Channel[]): Promise<void> {
    const rows = await Promise.all(channels.map(channel => this.api.get(`/notifications/outbox?${new URLSearchParams({ page: '1', perPage: '1', channelId: String(channel.id) })}`, OutboxPageSchema)
      .then(page => [channel.id, page.items[0] ?? null] as const).catch(() => undefined)));
    this.deliveries.set(Object.fromEntries(rows.filter(row => row !== undefined)));
  }
  destination(channel: Channel): string {
    if (channel.kind === 'telegram') return this.i18n.t(channel.config.threadId === null ? 'Chat {chat}' : 'Chat {chat} · topic {thread}', { chat: channel.config.chatId, thread: channel.config.threadId ?? '' });
    const recipients = new Set(Object.values(channel.config.recipients).flat()).size;
    return this.i18n.t('{host}:{port} · {count} recipients', { host: channel.config.host, port: channel.config.port, count: recipients });
  }
  recipients(channel: Channel, severity: Severity): string { return channel.kind === 'email' ? bySeverity(channel.config.recipients, severity).join(', ') : ''; }
  needsSecret(channel: Channel): boolean { return !channel.hasSecret && (channel.kind === 'telegram' || channel.config.username !== null); }
  open(channel: Channel | null = null): void { if (this.permissions.admin() && !this.state.busy()) { this.detailDialog().close(); this.editor().open(channel, this.defaultThreshold()); } }
  showDetails(channel: Channel): void { this.detail.set(channel); this.detailDialog().show(); }
  saved(channel: Channel): void { this.replace(channel); }
  private replace(channel: Channel): void {
    this.channels.update(items => items.some(item => item.id === channel.id) ? items.map(item => item.id === channel.id ? channel : item) : [...items, channel]);
    if (this.detail()?.id === channel.id) this.detail.set(channel);
  }
  toggle(channel: Channel): Promise<void> {
    if (!this.permissions.admin() || this.editor().state.busy()) return Promise.resolve();
    return this.state.run(async () => { this.replace(await this.api.patch(`/notifications/channels/${channel.id}`, ChannelSchema, { enabled: !channel.enabled })); });
  }
  async remove(channel: Channel): Promise<void> {
    if (!this.permissions.admin() || this.state.busy() || this.editor().state.busy()) return;
    if (!await this.confirm.ask({ title: 'Delete notification channel', message: message('Delete {name}?', { name: channel.name }), confirmLabel: 'Delete channel' })) return;
    if (!this.permissions.admin()) return;
    return this.state.run(async () => {
      await this.api.delete(`/notifications/channels/${channel.id}`); this.channels.update(items => items.filter(item => item.id !== channel.id));
      if (this.detail()?.id === channel.id) this.detailDialog().close();
    });
  }
  test(channel: Channel): Promise<void> {
    if (!this.permissions.admin() || this.editor().state.busy()) return Promise.resolve();
    return this.state.run(async () => {
      this.lastTest.set(null); this.testing.set(channel.name);
      try {
        const result = await this.api.post(`/notifications/channels/${channel.id}/test`, ChannelTestResultSchema, undefined, { timeoutMs: 30_000 });
        this.lastTest.set({ name: channel.name, result }); this.replace({ ...channel, lastTestAt: result.testedAt, lastTestOk: result.ok });
      } finally { this.testing.set(null); }
    });
  }
}
