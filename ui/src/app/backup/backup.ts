import { MessageCatalog } from '../core/i18n/catalog';
import { I18nService, TranslatePipe, LocaleDatePipe } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, DestroyRef, computed, inject, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { Router } from '@angular/router';
import { AuditPageSchema, BACKUP_MAX_BYTES, BackupCreateRequestSchema, BackupPassphraseSchema, BackupRestoreFieldsSchema } from '@npc/shared';
import type { AuditEntry, BackupRestoreResponse } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { SessionStore } from '../core/api/session.store';
import { ActionState } from '../core/forms/action-state';
import { zodValidator } from '../core/forms/zod-validator';
import { FormErrorsComponent, watchForm } from '../hosts/form-errors';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DataTableComponent } from '../ui/data-table/data-table';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { ToastService } from '../ui/toast/toast.service';
import { BackupApi, downloadBackup } from './backup-api';

const text = () => new FormControl('', { nonNullable: true });
const createSchema = BackupCreateRequestSchema.extend({ repeatPassphrase: BackupPassphraseSchema })
  .refine(value => value.passphrase === value.repeatPassphrase, { path: ['repeatPassphrase'], message: 'Passphrases must match.' });

@Component({
  selector: 'app-backup', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ReactiveFormsModule, FormErrorsComponent, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, PageHeaderComponent],
  templateUrl: './backup.html', styleUrl: './backup.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class BackupComponent {
  readonly i18n = inject(I18nService);
  readonly heading = { title: 'Backup', description: 'Download an encrypted copy of this instance, or restore one. Backups are not kept on the server.' } as const satisfies Record<string, TranslationKey>;
  readonly catalog = inject(MessageCatalog);
  private readonly api = inject(BackupApi); private readonly confirm = inject(ConfirmService); private readonly json = inject(ApiClient); private readonly toasts = inject(ToastService);
  readonly session = inject(SessionStore); private readonly router = inject(Router);
  readonly state = new ActionState(); readonly history = new ActionState(); readonly notice = signal(''); readonly fileError = signal('');
  readonly selectedFile = signal<File | null>(null); readonly restarting = signal<BackupRestoreResponse | null>(null);
  readonly events = signal<AuditEntry[]>([]);
  readonly lastBackup = computed(() => this.events().find(entry => entry.action === 'backup.create') ?? null);
  readonly createDialog = viewChild<DialogComponent>('createDialog');
  readonly restoreDialog = viewChild<DialogComponent>('restoreDialog');
  readonly createForm = new FormGroup({ currentPassword: text(), passphrase: text(), repeatPassphrase: text() }, { validators: zodValidator(createSchema) });
  readonly restoreForm = new FormGroup({ currentPassword: text(), passphrase: text() }, { validators: zodValidator(BackupRestoreFieldsSchema) });
  readonly included: readonly TranslationKey[] = ['Users, roles, API tokens and passkeys', 'Hosts, access lists and settings', 'Certificates, private keys and ACME accounts', 'DNS credentials and notification channels (sealed)', 'The master key, GeoIP data, trusted proxy lists and CrowdSec allowlists'];
  readonly excluded: readonly TranslationKey[] = ['Logs and rendered nginx configurations', 'Blocklist and hub items'];
  private readonly lifetime = new AbortController();
  private timer: ReturnType<typeof setTimeout> | undefined;
  constructor() {
    watchForm(this.createForm); watchForm(this.restoreForm);
    inject(DestroyRef).onDestroy(() => { this.lifetime.abort(); clearTimeout(this.timer); this.createForm.reset(); this.restoreForm.reset(); });
    if (this.session.role() === 'admin') void this.loadHistory();
  }
  loadHistory(): Promise<void> {
    return this.history.run(async () => { this.events.set((await this.json.get('/audit?objectType=backup&page=1&perPage=10', AuditPageSchema)).items); });
  }
  openCreate(): void { this.createForm.reset(); this.state.error.set(''); this.notice.set(''); this.createDialog()?.show(); }
  openRestore(): void { this.restoreForm.reset(); this.selectedFile.set(null); this.fileError.set(''); this.state.error.set(''); this.restoreDialog()?.show(); }
  chooseFile(event: Event): void {
    const file = (event.target as HTMLInputElement).files?.[0] ?? null;
    this.selectedFile.set(null); this.fileError.set('');
    if (file && (!file.size || file.size > BACKUP_MAX_BYTES)) { this.fileError.set('Choose a backup file of at most 64 MiB.'); return; }
    this.selectedFile.set(file);
  }
  fileSize(file: File): string { return this.i18n.number(file.size / 1024 / 1024, { maximumFractionDigits: 1 }); }
  create(): Promise<void> {
    if (this.session.role() !== 'admin' || this.restarting()) return Promise.resolve();
    return this.state.run(async () => {
      this.notice.set('');
      const { currentPassword, passphrase } = this.createForm.getRawValue();
      try {
        const result = await this.api.create({ currentPassword, passphrase }); downloadBackup(result.blob, result.filename);
        this.notice.set('Backup downloaded. Keep the passphrase separately.'); this.toasts.show('Backup downloaded. Keep the passphrase separately.', 'success');
        this.createDialog()?.close(); void this.loadHistory();
      } finally { this.createForm.reset(); }
    }, this.createForm);
  }
  restore(): Promise<void> {
    if (this.session.role() !== 'admin' || this.restarting()) return Promise.resolve();
    return this.state.run(async () => {
      const file = this.selectedFile();
      if (!file) { this.fileError.set('Choose a backup file.'); return; }
      if (!await this.confirm.ask({ title: 'Restore backup', message: 'This replaces the current configuration, users and private keys. The instance will restart. Sign in with an account from the backup afterwards.', confirmLabel: 'Replace and restart' })) return;
      try {
        const health = await this.api.health(this.lifetime.signal), started = Date.now() - health.uptimeSeconds * 1000;
        this.restarting.set(await this.api.restore(file, this.restoreForm.getRawValue()));
        this.restoreDialog()?.close();
        this.session.clear(); this.selectedFile.set(null); this.poll(started);
      } finally { this.createForm.reset(); this.restoreForm.reset(); }
    }, this.restoreForm);
  }
  relative(value: string): string { return this.i18n.relative(value); }
  private poll(previousStart: number): void {
    this.timer = setTimeout(() => {
      void (async () => {
        if (this.lifetime.signal.aborted) return;
        try {
          const health = await this.api.health(this.lifetime.signal);
          if (Date.now() - health.uptimeSeconds * 1000 > previousStart + 250) {
            if (!this.lifetime.signal.aborted) await this.router.navigateByUrl('/login');
            return;
          }
        } catch { }
        if (!this.lifetime.signal.aborted) this.poll(previousStart);
      })();
    }, 2000);
  }
}
