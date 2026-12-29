import { I18nService, LocaleDatePipe, TranslatePipe, message } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { DnsCredentialInputSchema, DnsCredentialSchema, DnsCredentialTestResultSchema } from '@npc/shared';
import type { DnsCredential, DnsCredentialTestResult } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, zodValidator } from '../core/forms/zod-validator';
import { watchForm } from '../hosts/form-errors';
import { fetchAll, LocalTable, ResourcePermissions } from '../hosts/resource-state';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DataTableComponent } from '../ui/data-table/data-table';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { PaginationComponent } from '../ui/pagination/pagination';
import { ToastService } from '../ui/toast/toast.service';
import { verbatim } from './certificate-model';

@Component({
  selector: 'app-dns-credentials', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ReactiveFormsModule, RouterLink, BadgeComponent, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, PageHeaderComponent, PaginationComponent],
  templateUrl: './dns-credentials.html', styleUrl: './certificates.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class DnsCredentialsComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); private readonly toasts = inject(ToastService);
  private readonly confirm = inject(ConfirmService);
  readonly title: TranslationKey = 'DNS credentials';
  readonly description: TranslationKey = 'Cloudflare API tokens for Let’s Encrypt DNS challenges. Tokens are write-only and never shown again.';
  readonly permissions = new ResourcePermissions(); readonly state = new ActionState(); readonly loading = new ActionState();
  readonly table = new LocalTable<DnsCredential>(credential => `${credential.name} ${credential.provider}`);
  readonly form = new FormGroup({ name: new FormControl('', { nonNullable: true }), provider: new FormControl('cloudflare', { nonNullable: true }), apiToken: new FormControl('', { nonNullable: true }) }, { validators: zodValidator(DnsCredentialInputSchema) });
  readonly errorFor = fieldError; readonly verbatim = verbatim;
  readonly testResult = signal<DnsCredentialTestResult | null>(null); readonly testedName = signal(''); readonly testing = signal<number | null>(null);
  readonly editor = signal<{ readonly item: DnsCredential | null } | null>(null); readonly submitted = signal(false);
  readonly dialog = viewChild(DialogComponent);
  readonly canClose = async (): Promise<boolean> => {
    if (this.state.busy()) return false;
    if (!this.form.dirty) return true;
    return this.confirm.ask({ title: 'Discard changes?', message: 'This DNS credential is not saved yet.', confirmLabel: 'Discard changes' });
  };
  constructor() { watchForm(this.form); void this.load(); }
  load(): Promise<void> { return this.loading.run(async () => this.table.replace(await fetchAll(this.api, '/dns-credentials', DnsCredentialSchema))); }
  editorTitle(item: DnsCredential | null): TranslationKey { return item ? 'Edit DNS credential' : 'Add DNS credential'; }
  openEditor(item: DnsCredential | null): void {
    if (item ? !this.permissions.canEdit(item) : !this.permissions.writable()) return;
    this.form.reset({ name: item?.name ?? '', provider: 'cloudflare', apiToken: '' });
    this.submitted.set(false); this.state.error.set(''); this.editor.set({ item });
  }
  save(): Promise<void> {
    const mode = this.editor();
    this.submitted.set(true);
    return this.state.run(async () => {
      const body = DnsCredentialInputSchema.parse(this.form.getRawValue());
      const saved = mode?.item ? await this.api.patch(`/dns-credentials/${mode.item.id}`, DnsCredentialSchema, body) : await this.api.post('/dns-credentials', DnsCredentialSchema, body);
      const items = this.table.items();
      this.table.replace(items.some(item => item.id === saved.id) ? items.map(item => item.id === saved.id ? saved : item) : [...items, saved]);
      this.form.reset({ name: '', provider: 'cloudflare', apiToken: '' });
      this.toasts.show(mode?.item ? message('DNS credential {name} saved.', { name: saved.name }) : 'DNS credential created.', 'success');
      this.editor.set(null);
    }, this.form);
  }
  test(item: DnsCredential): Promise<void> { return this.state.run(async () => {
    this.testResult.set(null); this.testedName.set(item.name); this.testing.set(item.id);
    try {
      const result = await this.api.post(`/dns-credentials/${item.id}/test`, DnsCredentialTestResultSchema);
      this.testResult.set(result); this.toasts.show(message('Credential test: {status}. {result}', { status: message(result.success ? 'Success' : 'Failed'), result: { key: result.message, params: {} } }), result.success ? 'success' : 'error');
    } finally { this.testing.set(null); }
  }); }
  async remove(item: DnsCredential): Promise<void> {
    if (!await this.confirm.ask({ title: 'Delete DNS credential', message: message('Delete DNS credential {name}?', { name: item.name }), confirmLabel: 'Delete DNS credential' })) return;
    await this.state.run(async () => { await this.api.delete(`/dns-credentials/${item.id}`); this.table.replace(this.table.items().filter(credential => credential.id !== item.id)); this.testResult.set(null); this.toasts.show('DNS credential deleted.', 'success'); });
  }
}
