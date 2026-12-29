import { MessageCatalog } from '../core/i18n/catalog';
import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, inject, output, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { ChannelInputSchema, ChannelPatchSchema, ChannelSchema, DeliveryModeSchema, EventTypeSchema, SeveritySchema, defaultRouting, z } from '@npc/shared';
import type { Channel, ChannelKind, DeliveryMode, Severity } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { zodValidator } from '../core/forms/zod-validator';
import { FormErrorsComponent, watchForm } from '../hosts/form-errors';
import { ResourcePermissions } from '../hosts/resource-state';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DataTableComponent } from '../ui/data-table/data-table';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { TabsComponent } from '../ui/tabs/tabs';
import type { TabItem } from '../ui/tabs/tabs';
import { ToastService } from '../ui/toast/toast.service';
import { channelKindLabel, thresholdHints } from './labels';

const text = (value = '') => new FormControl(value, { nonNullable: true });
const check = (value = false) => new FormControl(value, { nonNullable: true });
export function quietMinutes(value: string): number | null {
  if (!value) return null;
  if (!/^\d{2}:\d{2}$/.test(value)) return NaN;
  const [hours, minutes] = value.split(':').map(Number);
  return hours! < 24 && minutes! < 60 ? hours! * 60 + minutes! : NaN;
}
export function quietTime(value: number | null): string { return value === null ? '' : `${String(Math.floor(value / 60)).padStart(2, '0')}:${String(value % 60).padStart(2, '0')}`; }
export const recipientList = (value: string): string[] => value.split(/[,\n]+/).map(item => item.trim()).filter(Boolean);

type EditorTab = 'channel' | 'recipients' | 'delivery' | 'routing';
interface FormIssue { path: PropertyKey[]; message: string; }
const issuePaths = new Map(Object.entries({
  name: 'name', chatId: 'config.chatId', threadId: 'config.threadId', host: 'config.host', port: 'config.port', security: 'config.security',
  username: 'config.username', from: 'config.from', critical: 'config.recipients.critical', high: 'config.recipients.high', medium: 'config.recipients.medium',
  low: 'config.recipients.low', secret: 'secret', digestHour: 'digestHour', quietFrom: 'quietFrom', quietTo: 'quietTo', threshold: 'threshold',
}));
const tabControls = new Map<EditorTab, readonly string[]>(Object.entries({
  channel: ['name', 'chatId', 'threadId', 'host', 'port', 'security', 'username', 'from', 'secret'],
  recipients: ['critical', 'high', 'medium', 'low'], delivery: ['threshold', 'digestHour', 'quietFrom', 'quietTo'], routing: [],
}) as [EditorTab, readonly string[]][]);

@Component({
  selector: 'app-channel-editor', standalone: true, imports: [TranslatePipe, ReactiveFormsModule, FormErrorsComponent, BadgeComponent, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, TabsComponent],
  templateUrl: './channel-editor.html', styleUrl: './channel-editor.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ChannelEditorComponent {
  readonly i18n = inject(I18nService);
  readonly catalog = inject(MessageCatalog);
  private readonly api = inject(ApiClient); private readonly confirm = inject(ConfirmService); private readonly toasts = inject(ToastService);
  readonly permissions = new ResourcePermissions(); readonly saved = output<Channel>();
  readonly state = new ActionState(); readonly editing = signal<Channel | null>(null); readonly dialog = viewChild.required(DialogComponent);
  readonly severities = SeveritySchema.options; readonly eventTypes = EventTypeSchema.options; readonly modes = DeliveryModeSchema.options; readonly thresholdHints = thresholdHints; readonly kindLabel = channelKindLabel;
  readonly form = new FormGroup({
    kind: new FormControl<ChannelKind>('telegram', { nonNullable: true }), name: text(), enabled: check(true), threshold: new FormControl<Severity>('high', { nonNullable: true }),
    digestHour: new FormControl<number | null>(8), quietFrom: text(), quietTo: text(), secret: text(), clearSecret: check(),
    chatId: text(), threadId: new FormControl<number | null>(null), host: text(), port: new FormControl<number | null>(587), security: text('starttls'), username: text(), from: text(),
    critical: text(), high: text(), medium: text(), low: text(),
    routing: new FormGroup(Object.fromEntries(Object.entries(defaultRouting).map(([type, mode]) => [type, new FormControl<DeliveryMode>(mode, { nonNullable: true })]))),
  });
  readonly fields = this.form.controls;
  readonly schema = z.unknown().transform(() => this.body()).superRefine((body, context) => {
    const existing = this.editing();
    const parsed = (existing ? ChannelPatchSchema : ChannelInputSchema).safeParse(body, { jitless: true });
    if (!parsed.success) for (const issue of parsed.error.issues) context.addIssue({ code: 'custom', path: issue.path, message: issue.message });
    if (!existing) return;
    const value = this.form.getRawValue(), requiresSecret = existing.kind === 'telegram' || !!value.username;
    if (value.enabled && requiresSecret && (value.clearSecret || (!existing.hasSecret && !value.secret))) context.addIssue({ code: 'custom', path: ['secret'], message: 'Provide credentials before enabling this channel, or disable it to clear credentials.' });
    if (value.secret && !value.clearSecret) {
      const complete = ChannelInputSchema.safeParse({ ...body, kind: existing.kind }, { jitless: true });
      if (!complete.success) for (const issue of complete.error.issues) context.addIssue({ code: 'custom', path: issue.path, message: issue.message });
    }
  });
  readonly tab = signal<EditorTab>('channel'); readonly submitted = signal(false);
  private readonly version = signal(0);
  readonly kind = computed((): ChannelKind => { this.version(); return this.editing()?.kind ?? this.fields.kind.value; });
  readonly tabs = computed((): TabItem[] => {
    this.version();
    const invalid = (tab: EditorTab) => this.submitted() && (tabControls.get(tab) ?? []).some(name => !!this.error(name));
    return [
      { id: 'channel', label: 'Channel', invalid: invalid('channel') },
      { id: 'recipients', label: 'Recipients', hidden: this.kind() !== 'email', invalid: invalid('recipients') || (this.submitted() && !!this.recipientsError()) },
      { id: 'delivery', label: 'Delivery', invalid: invalid('delivery') },
      { id: 'routing', label: 'Event routing' },
    ];
  });
  readonly canClose = async (): Promise<boolean> => {
    if (this.state.busy()) return false;
    if (!this.form.dirty) return true;
    return this.confirm.ask({ title: 'Discard changes?', message: 'Your changes to this channel are not saved.', confirmLabel: 'Discard changes' });
  };
  constructor() {
    watchForm(this.form);
    this.form.events.subscribe(() => this.version.update(value => value + 1));
    this.form.setValidators(zodValidator(this.schema));
  }
  open(channel: Channel | null = null, threshold: Severity = 'high'): void {
    if (!this.permissions.admin() || this.state.busy()) return;
    this.editing.set(channel); this.state.error.set(''); this.tab.set('channel'); this.submitted.set(false);
    this.form.reset({ kind: channel?.kind ?? 'telegram', name: channel?.name ?? '', enabled: channel?.enabled ?? true, threshold: channel?.threshold ?? threshold,
      digestHour: channel?.digestHour ?? 8, quietFrom: quietTime(channel?.quietFrom ?? null), quietTo: quietTime(channel?.quietTo ?? null), secret: '', clearSecret: false,
      chatId: channel?.kind === 'telegram' ? channel.config.chatId : '', threadId: channel?.kind === 'telegram' ? channel.config.threadId : null,
      host: channel?.kind === 'email' ? channel.config.host : '', port: channel?.kind === 'email' ? channel.config.port : 587,
      security: channel?.kind === 'email' ? channel.config.security : 'starttls', username: channel?.kind === 'email' ? channel.config.username ?? '' : '', from: channel?.kind === 'email' ? channel.config.from : '',
      critical: channel?.kind === 'email' ? channel.config.recipients.critical.join('\n') : '', high: channel?.kind === 'email' ? channel.config.recipients.high.join('\n') : '',
      medium: channel?.kind === 'email' ? channel.config.recipients.medium.join('\n') : '', low: channel?.kind === 'email' ? channel.config.recipients.low.join('\n') : '', routing: { ...(channel?.routing ?? defaultRouting) },
    });
    this.dialog().show();
  }
  resetRouting(): void { if (this.permissions.admin()) { this.fields.routing.setValue({ ...defaultRouting }); this.fields.routing.markAsDirty(); } }
  setSecurity(value: string): void { if (value === 'tls' && this.fields.port.value === 587) this.fields.port.setValue(465); if (value === 'starttls' && this.fields.port.value === 465) this.fields.port.setValue(587); }
  body(): Record<string, unknown> {
    const value = this.form.getRawValue(), existing = this.editing(), kind = existing?.kind ?? value.kind;
    return { ...(!existing ? { kind } : {}), name: value.name, enabled: value.enabled, threshold: value.threshold, digestHour: value.digestHour,
      quietFrom: quietMinutes(value.quietFrom), quietTo: quietMinutes(value.quietTo), routing: value.routing,
      config: kind === 'telegram' ? { chatId: value.chatId, threadId: value.threadId } : { host: value.host, port: value.port, security: value.security, username: value.username || null, from: value.from,
        recipients: { critical: recipientList(value.critical), high: recipientList(value.high), medium: recipientList(value.medium), low: recipientList(value.low) } },
      ...(existing && value.clearSecret ? { secret: null } : value.secret ? { secret: value.secret } : {}),
    };
  }
  private issues(): FormIssue[] { const issues: unknown = this.form.errors?.['zod']; return Array.isArray(issues) ? issues as FormIssue[] : []; }
  error(name: string): string {
    const control = this.form.get(name), path = issuePaths.get(name);
    if (!control || !path || (!control.touched && !this.submitted())) return '';
    const server: unknown = control.errors?.['server'];
    if (typeof server === 'string') return server;
    return this.issues().find(issue => { const joined = issue.path.join('.'); return joined === path || joined.startsWith(`${path}.`); })?.message ?? '';
  }
  recipientsError(): string { return this.submitted() ? this.issues().find(issue => issue.path.join('.') === 'config')?.message ?? '' : ''; }
  quietError(): string { return this.submitted() || this.fields.quietTo.touched ? this.issues().find(issue => issue.path.length === 0)?.message ?? '' : ''; }
  dismissed(): void { this.fields.secret.reset(); this.form.markAsUntouched(); this.submitted.set(false); }
  save(): Promise<void> {
    if (!this.permissions.admin()) return Promise.resolve();
    this.submitted.set(true);
    if (this.form.invalid) {
      this.form.markAllAsTouched(); this.version.update(value => value + 1);
      const first = this.tabs().find(tab => tab.invalid && !tab.hidden);
      if (first) this.tab.set(first.id as EditorTab);
    }
    return this.state.run(async () => {
      const body = this.schema.parse(this.form.getRawValue(), { jitless: true }), existing = this.editing();
      try {
        const result = existing ? await this.api.patch(`/notifications/channels/${existing.id}`, ChannelSchema, body) : await this.api.post('/notifications/channels', ChannelSchema, body);
        this.dialog().close(); this.saved.emit(result);
        this.toasts.show(message(existing ? 'Saved {name}.' : 'Created {name}.', { name: result.name }), 'success');
      } finally { this.fields.secret.reset(); }
    }, this.form);
  }
}
