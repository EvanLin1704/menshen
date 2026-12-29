import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, effect, inject, signal, untracked } from '@angular/core';
import { RouterLink, RouterOutlet } from '@angular/router';
import { CertificateSchema, DeleteMutationResponseSchema } from '@npc/shared';
import type { ApplyResult, Certificate } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fetchAll, LocalTable, ResourcePermissions, ResourceState } from '../hosts/resource-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DataTableComponent } from '../ui/data-table/data-table';
import { IconComponent } from '../ui/icon/icon';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { PaginationComponent } from '../ui/pagination/pagination';
import { ToastService } from '../ui/toast/toast.service';
import { AcmeBannerComponent } from './acme-banner';
import { CertificateChanges, expiry, keyTypeLabel, savePem, shortDate, statusLabel, statusTone, typeIcon, typeLabel, typeTone } from './certificate-model';
import { CertificateTransport } from './certificate-transport';

@Component({
  selector: 'app-certificate-list', standalone: true,
  imports: [TranslatePipe, RouterLink, RouterOutlet, AcmeBannerComponent, ApplyResultComponent, BadgeComponent, ButtonComponent, DataTableComponent, IconComponent, PageHeaderComponent, PaginationComponent],
  templateUrl: './certificate-list.html', styleUrl: './certificates.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class CertificateListComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); private readonly transport = inject(CertificateTransport);
  private readonly confirm = inject(ConfirmService); private readonly toasts = inject(ToastService); private readonly changes = inject(CertificateChanges);
  readonly title: TranslationKey = 'Certificates';
  readonly description: TranslationKey = 'TLS certificates for your hosts: self-renewing Let’s Encrypt certificates, your own uploads and client CAs.';
  readonly permissions = new ResourcePermissions(); readonly loading = new ActionState(); readonly state = new ResourceState();
  readonly table = new LocalTable<Certificate>(certificate => [certificate.name, ...certificate.domainNames, this.i18n.t(typeLabel(certificate)), this.i18n.t(statusLabel(certificate)), certificate.status, keyTypeLabel(certificate)].join(' '));
  readonly renewing = signal<number | null>(null);
  readonly failedApply = computed((): ApplyResult | null => { const apply = this.state.apply(); return apply && (apply.status === 'failed' || apply.status === 'rolled_back') ? apply : null; });
  readonly statusTone = statusTone; readonly statusLabel = statusLabel; readonly typeLabel = typeLabel; readonly typeIcon = typeIcon; readonly typeTone = typeTone;
  readonly keyType = keyTypeLabel; readonly expiry = (certificate: Certificate) => expiry(certificate); readonly shortDate = shortDate;
  private readonly createdAt = Date.now();
  constructor() {
    void this.load();
    effect(() => {
      const change = this.changes.last();
      if (!change || change.at < this.createdAt) return;
      untracked(() => { if (change.certificate) this.upsert(change.certificate); else this.table.replace(this.table.items().filter(item => item.id !== change.id)); });
    });
  }
  load(): Promise<void> { return this.loading.run(async () => this.table.replace(await fetchAll(this.api, '/certificates', CertificateSchema))); }
  private upsert(certificate: Certificate): void {
    const items = this.table.items();
    this.table.replace(items.some(item => item.id === certificate.id) ? items.map(item => item.id === certificate.id ? certificate : item) : [certificate, ...items]);
  }
  renew(certificate: Certificate): Promise<void> { return this.state.run(async () => {
    this.renewing.set(certificate.id);
    try {
      const result = await this.transport.renew(certificate.id);
      this.upsert(result.item); this.state.report(result.apply);
      if (result.item.status !== 'issued') this.toasts.show(message('{name} was not renewed: {reason}', { name: result.item.name, reason: { key: result.item.lastError ?? 'The certificate authority did not issue the certificate.', params: {} } }), 'error');
    } finally { this.renewing.set(null); }
  }); }
  download(certificate: Certificate): Promise<void> { return this.state.run(async () => savePem(await this.transport.download(certificate.id), certificate.id)); }
  async remove(certificate: Certificate): Promise<void> {
    if (!await this.confirm.ask({ title: 'Delete certificate', message: message('Delete certificate {name}? A certificate in use cannot be deleted.', { name: certificate.name }), confirmLabel: 'Delete certificate' })) return;
    await this.state.run(async () => {
      const result = await this.api.delete(`/certificates/${certificate.id}`, DeleteMutationResponseSchema);
      this.table.replace(this.table.items().filter(item => item.id !== certificate.id));
      this.toasts.show(message('Certificate {name} deleted.', { name: certificate.name }), 'success');
      if (result.apply.status === 'failed' || result.apply.status === 'rolled_back') this.state.report(result.apply);
    });
  }
}
