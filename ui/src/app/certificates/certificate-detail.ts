import { I18nService, TranslatePipe, message, LocaleDatePipe } from '../core/i18n/i18n';
import type { Translation } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { ActivatedRoute, Router } from '@angular/router';
import { CertificateMutationResponseSchema, CertificateSchema, CertificateUpdateSchema, DeleteMutationResponseSchema } from '@npc/shared';
import type { ApplyResult, Certificate } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, zodValidator } from '../core/forms/zod-validator';
import { ResourcePermissions, ResourceState } from '../hosts/resource-state';
import { watchForm } from '../hosts/form-errors';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { ToastService } from '../ui/toast/toast.service';
import { CertificateChanges, expiry, keyTypeLabel, savePem, statusLabel, statusTone, typeIcon, typeLabel, typeTone, verbatim } from './certificate-model';
import { CertificateTransport } from './certificate-transport';

@Component({
  selector: 'app-certificate-detail', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ReactiveFormsModule, ApplyResultComponent, BadgeComponent, ButtonComponent, DialogComponent, IconComponent],
  templateUrl: './certificate-detail.html', styleUrl: './certificates.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class CertificateDetailComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); private readonly transport = inject(CertificateTransport); private readonly router = inject(Router);
  private readonly confirm = inject(ConfirmService); private readonly toasts = inject(ToastService); private readonly changes = inject(CertificateChanges);
  readonly id = Number(inject(ActivatedRoute).snapshot.paramMap.get('id'));
  readonly certificate = signal<Certificate | null>(null); readonly deleted = signal(false); readonly elapsed = signal<number | null>(null);
  readonly permissions = new ResourcePermissions(); readonly loading = new ActionState(); readonly state = new ResourceState();
  readonly form = new FormGroup({ name: new FormControl('', { nonNullable: true }) }, { validators: zodValidator(CertificateUpdateSchema) });
  readonly errorFor = fieldError; readonly statusTone = statusTone; readonly statusLabel = statusLabel; readonly typeLabel = typeLabel; readonly typeIcon = typeIcon; readonly typeTone = typeTone;
  readonly keyType = keyTypeLabel; readonly expiry = (certificate: Certificate) => expiry(certificate);
  readonly dialog = viewChild(DialogComponent);
  readonly dialogTitle = computed((): Translation => { const item = this.certificate(); return item ? verbatim(item.name) : 'Certificate details'; });
  readonly dialogSubtitle = computed((): Translation => {
    const item = this.certificate();
    if (item?.kind !== 'server' || !item.domainNames.length) return '';
    const names = item.domainNames;
    return verbatim(names.slice(0, 3).join(', ') + (names.length > 3 ? ` +${names.length - 3}` : '')); });
  readonly failedApply = computed((): ApplyResult | null => { const apply = this.state.apply(); return apply && (apply.status === 'failed' || apply.status === 'rolled_back') ? apply : null; });
  readonly canClose = async (): Promise<boolean> => {
    if (this.elapsed() !== null) return this.confirm.ask({ title: 'Stop waiting?', message: 'The renewal keeps running on the server. Refresh the certificate list later to see the result.', confirmLabel: 'Close anyway' });
    if (!this.form.dirty) return true;
    return this.confirm.ask({ title: 'Discard changes?', message: 'The new name is not saved yet.', confirmLabel: 'Discard changes' });
  };
  private abandoned = false;
  constructor() { watchForm(this.form); void this.load(); }
  load(): Promise<void> { return this.loading.run(async () => this.populate(await this.api.get(`/certificates/${this.id}`, CertificateSchema))); }
  private populate(item: Certificate): void { this.certificate.set(item); this.form.reset({ name: item.name }); }
  canRenew(item: Certificate): boolean { return item.provider === 'acme' && this.permissions.canEdit(item); }
  rename(): Promise<void> { return this.state.run(async () => {
    const result = await this.api.patch(`/certificates/${this.id}`, CertificateMutationResponseSchema, CertificateUpdateSchema.parse(this.form.getRawValue()));
    this.populate(result.item); this.changes.saved(result.item); this.state.report(result.apply);
  }, this.form); }
  renew(): Promise<void> { return this.state.run(async () => {
    const startedAt = Date.now(), timer = setInterval(() => this.elapsed.set(Math.round((Date.now() - startedAt) / 1000)), 1000);
    this.elapsed.set(0);
    try {
      const result = await this.transport.renew(this.id);
      this.populate(result.item); this.changes.saved(result.item); this.state.report(result.apply);
    } finally { clearInterval(timer); this.elapsed.set(null); }
  }); }
  async remove(): Promise<void> {
    if (!await this.confirm.ask({ title: 'Delete certificate', message: message('Delete certificate {name}? A certificate in use cannot be deleted.', { name: this.certificate()?.name }), confirmLabel: 'Delete certificate' })) return;
    await this.state.run(async () => {
      const name = this.certificate()?.name ?? '';
      const result = await this.api.delete(`/certificates/${this.id}`, DeleteMutationResponseSchema);
      this.changes.removed(this.id); this.certificate.set(null); this.deleted.set(true);
      if (result.apply.status === 'failed' || result.apply.status === 'rolled_back') this.state.report(result.apply);
      this.toasts.show(message('Certificate {name} deleted.', { name }), 'success');
      if (!this.abandoned) this.dialog()?.close();
    });
  }
  download(): Promise<void> { return this.state.run(async () => savePem(await this.transport.download(this.id), this.id)); }
  closed(): void { this.abandoned = true; void this.router.navigate(['/certificates']); }
}
