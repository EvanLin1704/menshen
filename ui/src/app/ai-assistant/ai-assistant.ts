import { ChangeDetectionStrategy, Component, ElementRef, computed, effect, inject, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { ApiTokenCreateSchema, ApiTokenCreatedSchema, ApiTokenSchema, SettingsMutationResponseSchema, SettingsPatchSchema, SettingsSchema, z } from '@npc/shared';
import type { ApiToken } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, zodValidator } from '../core/forms/zod-validator';
import { I18nService, LocaleDatePipe, TranslatePipe, message } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { watchForm } from '../hosts/form-errors';
import { fetchAll } from '../hosts/resource-state';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DataTableComponent } from '../ui/data-table/data-table';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import type { IconName } from '../ui/icon/icon-names';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { TabsComponent } from '../ui/tabs/tabs';
import type { TabItem } from '../ui/tabs/tabs';
import { ToastService } from '../ui/toast/toast.service';
import { connectionFor, mcpAddress, sendsTokenInClearText } from './connection';
import { CopyFieldComponent } from './copy-field';
import { ProposalListComponent } from './proposal-list';

const day = 86_400_000;
const clockTolerance = 600_000;
const defaultLifetime = 90;
const lifetimes: readonly { readonly days: number; readonly label: TranslationKey }[] = [
  { days: 30, label: '30 days' }, { days: defaultLifetime, label: '90 days' }, { days: 365, label: '365 days' },
];
const expiryAfter = (days: number): Date => new Date(Date.now() + days * day - clockTolerance);
type Access = 'propose' | 'read';
const defaultAccess: Access = 'propose';
const accessScopes: Readonly<Record<Access, ApiToken['scopes']>> = { propose: ['mcp', 'mcp_propose'], read: ['mcp'] };
const accessTexts: Readonly<Record<Access, { readonly label: TranslationKey; readonly hint: TranslationKey }>> = {
  propose: { label: 'Look up and propose changes', hint: 'Changes take effect only after an administrator approves them.' },
  read: { label: 'Look up only', hint: 'Cannot propose changes.' },
};
const accessChoices = [defaultAccess, 'read'] as const satisfies readonly Access[];
const tokenFormSchema = z.object({ name: z.string(), access: z.enum(accessChoices), expiresAt: z.number() })
  .transform((value): unknown => ({ name: value.name, scopes: accessScopes[value.access], expiresAt: expiryAfter(value.expiresAt).toISOString() }))
  .pipe(ApiTokenCreateSchema);

const clients: readonly TabItem[] = [
  { id: 'claude', label: 'Claude Code' }, { id: 'codex', label: 'Codex CLI' }, { id: 'other', label: 'Other tools' },
];
const examples: readonly { readonly icon: IconName; readonly question: TranslationKey; readonly answer: TranslationKey }[] = [
  { icon: 'shield-alert', question: 'Why does the checkout page of shop.example return 403?', answer: 'Finds the WAF rule, IP ban or access rule that stopped the request and suggests the smallest adjustment.' },
  { icon: 'badge-check', question: 'Check what my hosts are missing.', answer: 'Lists missing certificates, HTTPS redirects, WAF protection and notifications, with the reason for each.' },
  { icon: 'globe', question: 'Point shop.example to 10.0.0.5:3000 and request a certificate.', answer: 'Prepares the host and its certificate as a proposal. They are set up after you approve it.' },
  { icon: 'list', question: 'Which requests were blocked in the last hour?', answer: 'Searches the access log and WAF alerts by host, IP address or path.' },
];

@Component({
  selector: 'app-ai-assistant', standalone: true,
  imports: [ReactiveFormsModule, RouterLink, LocaleDatePipe, TranslatePipe, BadgeComponent, ButtonComponent, CopyFieldComponent, DataTableComponent, DialogComponent, IconComponent, PageHeaderComponent, ProposalListComponent, TabsComponent],
  templateUrl: './ai-assistant.html', styleUrl: './ai-assistant.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AiAssistantComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); private readonly toasts = inject(ToastService); private readonly confirmation = inject(ConfirmService);
  readonly lifetimes = lifetimes; readonly accessChoices = accessChoices; readonly accessTexts = accessTexts; readonly clients = clients; readonly examples = examples; readonly errorFor = fieldError;
  readonly address = mcpAddress(location); readonly clearText = sendsTokenInClearText(location);
  readonly loading = new ActionState(); readonly state = new ActionState(); readonly enabled = signal<boolean | null>(null);
  readonly tokensLoading = new ActionState(); readonly tokenActions = new ActionState(); readonly tokens = signal<readonly ApiToken[]>([]);
  readonly tokenState = new ActionState(); readonly token = signal(''); readonly tokenCopied = signal(false);
  readonly connection = computed(() => connectionFor(this.address, this.token())); readonly client = signal('claude');
  readonly form = new FormGroup({
    name: new FormControl('', { nonNullable: true }), access: new FormControl<Access>(defaultAccess, { nonNullable: true }), expiresAt: new FormControl(defaultLifetime, { nonNullable: true }),
  }, { validators: zodValidator(tokenFormSchema) });
  readonly tokenDialog = viewChild.required<DialogComponent>('tokenDialog');
  private readonly createButton = viewChild<string, ElementRef<HTMLButtonElement>>('createButton', { read: ElementRef });
  private readonly created = viewChild<ElementRef<HTMLElement>>('created');
  readonly closeToken = async (): Promise<boolean> => {
    if (this.tokenState.busy()) return false;
    if (!this.token() || this.tokenCopied()) return true;
    return this.confirmation.ask({ title: 'Close without copying the token?', message: 'The token is shown only once. You would have to create a new one.', confirmLabel: 'Close anyway' });
  };

  constructor() {
    watchForm(this.form);
    effect(() => this.created()?.nativeElement.focus());
    void this.load();
  }

  async load(): Promise<void> {
    await this.loading.run(async () => { this.enabled.set((await this.api.get('/settings', SettingsSchema)).mcp.enabled); });
    if (this.enabled()) await this.loadTokens();
  }
  loadTokens(): Promise<void> {
    return this.tokensLoading.run(async () => {
      this.tokens.set((await fetchAll(this.api, '/api-tokens', ApiTokenSchema)).filter(token => token.scopes.includes('mcp')));
    });
  }

  async toggle(): Promise<void> {
    const enabled = this.enabled();
    if (enabled === null || this.state.busy()) return;
    if (enabled && !await this.confirmation.ask({ title: 'Disable the AI assistant', message: 'AI tools can no longer connect. Existing tokens stop working until you enable it again.', confirmLabel: 'Disable' })) return;
    await this.state.run(async () => {
      const body = SettingsPatchSchema.parse({ mcp: { enabled: !enabled } }, { jitless: true });
      const { item } = await this.api.patch('/settings', SettingsMutationResponseSchema, body);
      this.enabled.set(item.mcp.enabled);
      this.toasts.show(message(item.mcp.enabled ? 'AI assistant enabled.' : 'AI assistant disabled.'), 'success');
    });
    if (this.enabled() && !enabled) await this.loadTokens();
  }

  openToken(): void {
    this.tokenClosed(); this.client.set('claude');
    this.form.reset({ name: this.i18n.t('AI assistant'), access: defaultAccess, expiresAt: defaultLifetime });
    this.tokenDialog().show();
  }
  createToken(): Promise<void> {
    return this.tokenState.run(async () => {
      const { token, ...item } = await this.api.post('/api-tokens', ApiTokenCreatedSchema, tokenFormSchema.parse(this.form.getRawValue(), { jitless: true }));
      this.token.set(token); this.tokens.update(tokens => [item, ...tokens]);
    }, this.form);
  }
  finishToken(): void { this.tokenCopied.set(true); this.tokenDialog().close(); }
  tokenClosed(): void { this.token.set(''); this.tokenCopied.set(false); this.tokenState.error.set(''); this.form.reset(); }

  async revoke(token: ApiToken): Promise<void> {
    if (!await this.confirmation.ask({ title: 'Revoke token', message: message('Revoke {value1}? Clients using it will lose access immediately.', { value1: token.name }), confirmLabel: 'Revoke token' })) return;
    await this.tokenActions.run(async () => {
      await this.api.delete(`/api-tokens/${token.id}`);
      this.tokens.update(tokens => tokens.filter(item => item.id !== token.id));
      this.toasts.show(message('Revoked {name}.', { name: token.name }), 'success');
      this.createButton()?.nativeElement.focus();
    });
  }
  access(token: ApiToken): Access { return token.scopes.includes('mcp_propose') ? 'propose' : 'read'; }
  expired(token: ApiToken): boolean { return Date.parse(token.expiresAt) <= Date.now(); }
  expiresSoon(token: ApiToken): boolean { return !this.expired(token) && Date.parse(token.expiresAt) - Date.now() < 7 * day; }
  expiryDate(days: number): string | null { return this.i18n.date(expiryAfter(days), { dateStyle: 'medium' }); }
}
