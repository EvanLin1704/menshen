import { LanguageSwitchComponent } from '../../core/i18n/language-switch';
import { I18nService, TranslatePipe, LocaleDatePipe, message } from '../../core/i18n/i18n';
import type { TranslationKey } from '../../core/i18n/i18n';
import { passkeysSupported, registerPasskey } from './passkey-browser';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import type { WritableSignal } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { ApiTokenCreateSchema, ApiTokenCreatedSchema, ApiTokenPageSchema, PasswordChangeSchema, PasskeysSchema, PasskeySchema, PasskeyRenameSchema, PasskeyRegistrationOptionsSchema, TotpConfirmSchema, TotpDisableSchema, grammarMessages, z } from '@npc/shared';
import type { ApiToken, Passkey, TotpEnrollResponse } from '@npc/shared';
import { ApiClient } from '../../core/api/api-client';
import { AuthService } from '../../core/api/auth.service';
import { ActionState } from '../../core/forms/action-state';
import { fieldError, zodValidator } from '../../core/forms/zod-validator';
import { watchForm } from '../../hosts/form-errors';
import { BadgeComponent } from '../../ui/badge/badge';
import { ButtonComponent } from '../../ui/button/button';
import { ConfirmService } from '../../ui/confirm/confirm';
import { DataTableComponent } from '../../ui/data-table/data-table';
import { DialogComponent } from '../../ui/dialog/dialog';
import { IconComponent } from '../../ui/icon/icon';
import { PageHeaderComponent } from '../../ui/page-header/page-header';
import { PaginationComponent } from '../../ui/pagination/pagination';
import { QrCodeComponent } from '../../ui/qr-code/qr-code';
import { ToastService } from '../../ui/toast/toast.service';
import { initials, roleLabels, roleTones } from '../users/user-display';

const tokenFormSchema = ApiTokenCreateSchema.extend({ expiresAt: z.string() })
  .transform((v): unknown => ({ ...v, expiresAt: Number.isFinite(Date.parse(v.expiresAt)) ? new Date(v.expiresAt).toISOString() : v.expiresAt }))
  .pipe(ApiTokenCreateSchema);
const passwordFormSchema = PasswordChangeSchema.extend({ repeatPassword: z.string() })
  .refine(value => value.newPassword === value.repeatPassword, { path: ['repeatPassword'], message: 'Passwords must match.' });
const scopeLabels: Readonly<Record<ApiToken['scopes'][number], TranslationKey>> = { read: 'Read', write: 'Write', mcp: 'AI assistant', mcp_propose: 'Propose changes' };
const day = 86_400_000;
function localInput(date: Date): string {
  const pad = (value: number) => String(value).padStart(2, '0');
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`;
}
const expiryPresets: readonly { readonly days: number; readonly label: TranslationKey }[] = [
  { days: 7, label: '7 days' }, { days: 30, label: '30 days' }, { days: 90, label: '90 days' }, { days: 365, label: '1 year' },
];

@Component({
  selector: 'app-account', standalone: true,
  imports: [LanguageSwitchComponent, TranslatePipe, ReactiveFormsModule, RouterLink, LocaleDatePipe, BadgeComponent, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, PageHeaderComponent, PaginationComponent, QrCodeComponent],
  templateUrl: './account.html', styleUrl: './account.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AccountComponent {
  readonly i18n = inject(I18nService);
  readonly heading = { title: 'Account', description: 'Your profile, how you sign in, and your personal API tokens.' } as const satisfies Record<string, TranslationKey>;
  readonly auth = inject(AuthService); private readonly api = inject(ApiClient); private readonly toasts = inject(ToastService); private readonly confirmation = inject(ConfirmService);
  readonly errorFor = fieldError; readonly rules = grammarMessages; readonly roleLabels = roleLabels; readonly roleTones = roleTones; readonly expiryPresets = expiryPresets;
  readonly initials = computed(() => initials(this.auth.session.user()?.name));
  readonly state = new ActionState(); readonly passwordState = new ActionState(); readonly tokenState = new ActionState(); readonly loading = new ActionState();
  readonly tokenActions = new ActionState(); readonly passkeyActions = new ActionState();
  readonly enrollment = signal<TotpEnrollResponse | null>(null); readonly recoveryCodes = signal<string[]>([]); readonly token = signal('');
  readonly codesCopied = signal(false); readonly tokenCopied = signal(false);
  readonly tokens = signal<ApiToken[]>([]); readonly total = signal(0); readonly page = signal(1);
  readonly passwordDialog = viewChild.required<DialogComponent>('passwordDialog');
  readonly totpDialog = viewChild.required<DialogComponent>('totpDialog');
  readonly disableDialog = viewChild.required<DialogComponent>('disableDialog');
  readonly tokenDialog = viewChild.required<DialogComponent>('tokenDialog');
  readonly passkeyDialog = viewChild.required<DialogComponent>('passkeyDialog');
  readonly renameDialog = viewChild.required<DialogComponent>('renameDialog');
  readonly password = new FormGroup({ currentPassword: new FormControl('', { nonNullable: true }), newPassword: new FormControl('', { nonNullable: true }), repeatPassword: new FormControl('', { nonNullable: true }) }, { validators: zodValidator(passwordFormSchema) });
  readonly confirm = new FormGroup({ code: new FormControl('', { nonNullable: true }) }, { validators: zodValidator(TotpConfirmSchema) });
  readonly disable = new FormGroup({ password: new FormControl('', { nonNullable: true }), code: new FormControl('', { nonNullable: true }) }, { validators: zodValidator(TotpDisableSchema) });
  readonly scopeLabels = scopeLabels;
  readonly tokenForm = new FormGroup({ name: new FormControl('', { nonNullable: true }), expiresAt: new FormControl('', { nonNullable: true }), scopes: new FormControl<('read' | 'write')[]>(['read'], { nonNullable: true }) }, { validators: zodValidator(tokenFormSchema) });
  readonly passkeyState = new ActionState(); readonly passkeyLoading = new ActionState();
  readonly passkeys = signal<Passkey[]>([]); readonly passkeysAvailable = passkeysSupported();
  readonly passkeyForm = new FormGroup({ name: new FormControl('', { nonNullable: true }) }, { validators: zodValidator(PasskeyRenameSchema) });
  readonly editingPasskey = signal<Passkey | null>(null);
  readonly passkeyRename = new FormGroup({ name: new FormControl('', { nonNullable: true }) }, { validators: zodValidator(PasskeyRenameSchema) });
  readonly closeTotp = async (): Promise<boolean> => {
    if (this.state.busy()) return false;
    if (!this.recoveryCodes().length || this.codesCopied()) return true;
    return this.confirmation.ask({ title: 'Close without saving the codes?', message: 'Recovery codes are shown only once. Without them, losing your authenticator locks you out.', confirmLabel: 'Close anyway' });
  };
  readonly closeToken = async (): Promise<boolean> => {
    if (this.tokenState.busy()) return false;
    if (!this.token() || this.tokenCopied()) return true;
    return this.confirmation.ask({ title: 'Close without copying the token?', message: 'The token is shown only once. You would have to create a new one.', confirmLabel: 'Close anyway' });
  };
  constructor() {
    for (const form of [this.password, this.confirm, this.disable, this.tokenForm, this.passkeyForm, this.passkeyRename]) watchForm(form);
    void this.load(); void this.loadPasskeys();
  }

  openPassword(): void { this.password.reset(); this.passwordState.error.set(''); this.passwordDialog().show(); }
  changePassword(): Promise<void> {
    return this.passwordState.run(async () => {
      const { currentPassword, newPassword } = this.password.getRawValue();
      await this.auth.changePassword({ currentPassword, newPassword });
      this.password.reset(); this.passwordDialog().close(); this.toasts.show('Password changed. Other sessions were revoked.', 'success');
    }, this.password);
  }

  openTotp(): void { this.state.error.set(''); this.codesCopied.set(false); this.totpDialog().show(); void this.enroll(); }
  enroll(): Promise<void> { return this.state.run(async () => { this.enrollment.set(await this.auth.enroll()); this.recoveryCodes.set([]); }); }
  confirmTotp(): Promise<void> {
    return this.state.run(async () => {
      const result = await this.auth.confirm(this.confirm.controls.code.value);
      this.recoveryCodes.set(result.recoveryCodes); this.enrollment.set(null); this.confirm.reset();
      await this.auth.refresh();
    }, this.confirm);
  }
  finishTotp(): void { this.codesCopied.set(true); this.totpDialog().close(); }
  totpClosed(): void { this.enrollment.set(null); this.recoveryCodes.set([]); this.confirm.reset(); this.state.error.set(''); }
  openDisable(): void { this.disable.reset(); this.state.error.set(''); this.disableDialog().show(); }
  disableTotp(): Promise<void> {
    return this.state.run(async () => {
      await this.auth.disable(this.disable.getRawValue());
      this.disable.reset(); this.enrollment.set(null); this.recoveryCodes.set([]); this.disableDialog().close();
      this.toasts.show('Two-factor authentication disabled.', 'success');
    }, this.disable);
  }

  loadPasskeys(): Promise<void> {
    return this.passkeyLoading.run(async () => { this.passkeys.set(await this.api.get('/auth/passkeys', PasskeysSchema)); });
  }
  openPasskey(): void { this.passkeyForm.reset(); this.passkeyState.error.set(''); this.passkeyDialog().show(); }
  registerPasskey(): Promise<void> {
    return this.passkeyState.run(async () => {
      const name = PasskeyRenameSchema.parse(this.passkeyForm.getRawValue());
      const options = await this.api.post('/auth/passkeys/register/options', PasskeyRegistrationOptionsSchema);
      const response = await registerPasskey(options);
      const item = await this.api.post('/auth/passkeys/register/verify', PasskeySchema, response);
      await this.loadPasskeys();
      try { await this.api.patch(`/auth/passkeys/${item.id}`, PasskeySchema, name); }
      catch { throw new Error('Passkey registered, but its name could not be saved. Rename it in the list.'); }
      this.passkeyForm.reset(); await this.loadPasskeys(); this.passkeyDialog().close(); this.toasts.show('Passkey registered.', 'success');
    }, this.passkeyForm);
  }
  editPasskey(item: Passkey): void { this.editingPasskey.set(item); this.passkeyState.error.set(''); this.passkeyRename.reset({ name: item.name }); this.renameDialog().show(); }
  renamePasskey(): Promise<void> {
    return this.passkeyState.run(async () => {
      const item = this.editingPasskey(); if (!item) return;
      await this.api.patch(`/auth/passkeys/${item.id}`, PasskeySchema, PasskeyRenameSchema.parse(this.passkeyRename.getRawValue()));
      this.renameDialog().close(); this.editingPasskey.set(null); await this.loadPasskeys();
    }, this.passkeyRename);
  }
  async removePasskey(item: Passkey): Promise<void> {
    if (!await this.confirmation.ask({ title: 'Delete passkey', message: message('Delete {value1}? You can still sign in with your password.', { value1: item.name }), confirmLabel: 'Delete passkey' })) return;
    await this.passkeyActions.run(async () => { await this.api.delete(`/auth/passkeys/${item.id}`); await this.loadPasskeys(); });
  }

  load(page = this.page()): Promise<void> {
    return this.loading.run(async () => {
      const result = await this.api.get(`/api-tokens?page=${page}&perPage=50`, ApiTokenPageSchema);
      this.tokens.set(result.items); this.total.set(result.total); this.page.set(result.page);
    });
  }
  openToken(): void {
    this.token.set(''); this.tokenCopied.set(false); this.tokenState.error.set('');
    this.tokenForm.reset({ name: '', expiresAt: localInput(new Date(Date.now() + 90 * day)), scopes: ['read'] });
    this.tokenDialog().show();
  }
  setExpiry(days: number): void { this.tokenForm.controls.expiresAt.setValue(localInput(new Date(Date.now() + days * day))); this.tokenForm.controls.expiresAt.markAsDirty(); }
  createToken(): Promise<void> {
    return this.tokenState.run(async () => {
      const result = await this.api.post('/api-tokens', ApiTokenCreatedSchema, tokenFormSchema.parse(this.tokenForm.getRawValue()));
      this.token.set(result.token); this.tokenForm.reset({ scopes: ['read'] }); await this.load(1);
    }, this.tokenForm);
  }
  finishToken(): void { this.tokenCopied.set(true); this.token.set(''); this.tokenDialog().close(); }
  tokenClosed(): void { this.token.set(''); this.tokenForm.reset({ scopes: ['read'] }); this.tokenState.error.set(''); }
  hasScope(scope: 'read' | 'write'): boolean { return this.tokenForm.controls.scopes.value.includes(scope); }
  toggleScope(scope: 'read' | 'write', event: Event): void {
    if (!(event.target instanceof HTMLInputElement)) return;
    const control = this.tokenForm.controls.scopes;
    control.setValue(event.target.checked ? [...control.value, scope] : control.value.filter(value => value !== scope));
    control.markAsTouched(); control.markAsDirty();
  }
  async revoke(token: ApiToken): Promise<void> {
    if (!await this.confirmation.ask({ title: 'Revoke API token', message: message('Revoke {value1}? Clients using it will lose access immediately.', { value1: token.name }), confirmLabel: 'Revoke token' })) return;
    await this.tokenActions.run(async () => {
      await this.api.delete(`/api-tokens/${token.id}`);
      this.toasts.show(message('Revoked {name}.', { name: token.name }), 'success');
      await this.load(this.tokens().length === 1 ? Math.max(1, this.page() - 1) : this.page());
    });
  }
  expiresSoon(token: ApiToken): boolean { const left = Date.parse(token.expiresAt) - Date.now(); return left > 0 && left < 7 * day; }
  expired(token: ApiToken): boolean { return Date.parse(token.expiresAt) <= Date.now(); }
  relative(value: string): string { return this.i18n.relative(value); }
  secretLines(secret: string): string[] {
    const groups = secret.match(/.{1,4}/g) ?? [], half = Math.ceil(groups.length / 2);
    return [groups.slice(0, half).join(' '), groups.slice(half).join(' ')].filter(Boolean);
  }

  async copy(value: string, state: ActionState, copied?: WritableSignal<boolean>): Promise<void> {
    await state.run(async () => {
      try { await navigator.clipboard.writeText(value); }
      catch { throw new Error('Copy failed. Select the text and copy it manually.'); }
      copied?.set(true); this.toasts.show('Copied to clipboard.', 'success');
    });
  }
}
