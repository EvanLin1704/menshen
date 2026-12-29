import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { CertificateRequestSchema, DnsCredentialSchema, z } from '@npc/shared';
import type { ApplyResult, Certificate, DnsCredential } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, punycodeDomain, zodValidator } from '../core/forms/zod-validator';
import { DomainInputComponent } from '../hosts/domain-input';
import { watchForm } from '../hosts/form-errors';
import { fetchAll, ResourcePermissions, ResourceState } from '../hosts/resource-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import type { IconName } from '../ui/icon/icon-names';
import { ToastService } from '../ui/toast/toast.service';
import { AcmeBannerComponent } from './acme-banner';
import { CertificateChanges, statusLabel } from './certificate-model';
import { CertificateTransport } from './certificate-transport';

export type RequestPath = 'http-01' | 'dns-01' | 'custom' | 'client_ca';
interface PathOption { readonly id: RequestPath; readonly title: TranslationKey; readonly description: TranslationKey; readonly icon: IconName; }
export const requestPaths: readonly PathOption[] = [
  { id: 'http-01', title: 'HTTP challenge', description: 'The domains point to this server and port 80 is reachable from the internet. No wildcards.', icon: 'globe' },
  { id: 'dns-01', title: 'DNS challenge (Cloudflare)', description: 'Proves ownership with a Cloudflare API token. Allows wildcards and servers that port 80 cannot reach.', icon: 'network' },
  { id: 'custom', title: 'Custom certificate', description: 'A PEM certificate with its unencrypted private key and an optional chain.', icon: 'upload' },
  { id: 'client_ca', title: 'Client CA', description: 'The CA that signs your client certificates, for hosts that require mTLS.', icon: 'file-key' },
];
const text = () => new FormControl('', { nonNullable: true });
export function createCertificateForm() {
  return new FormGroup({ name: text(), domainNames: new FormControl<string[]>([], { nonNullable: true }), keyType: new FormControl('ec256', { nonNullable: true }), dnsCredentialId: new FormControl<number | null>(null), certificatePem: text(), privateKeyPem: text(), chainPem: text() });
}
type CertificateFormValue = ReturnType<ReturnType<typeof createCertificateForm>['getRawValue']>;
type PemField = 'certificatePem' | 'privateKeyPem' | 'chainPem';
export function certificateFormSchema(path: () => RequestPath) {
  return z.unknown().transform((value): unknown => {
    const input = value as CertificateFormValue;
    if (path() === 'client_ca') return { provider: 'custom', kind: 'client_ca', name: input.name, certificatePem: input.certificatePem, ...(input.chainPem === '' ? {} : { chainPem: input.chainPem }) };
    return path() === 'custom' ? { provider: 'custom', name: input.name, certificatePem: input.certificatePem, privateKeyPem: input.privateKeyPem, ...(input.chainPem === '' ? {} : { chainPem: input.chainPem }) } :
      { provider: 'acme', name: input.name, challenge: path(), domainNames: input.domainNames.map(punycodeDomain), keyType: input.keyType, ...(path() === 'dns-01' && input.dnsCredentialId !== null ? { dnsCredentialId: input.dnsCredentialId } : {}) };
  }).pipe(CertificateRequestSchema).superRefine((input, context) => {
    if (input.provider === 'acme' && input.challenge === 'http-01' && input.domainNames.some(domain => domain.startsWith('*.'))) context.addIssue({ code: 'custom', path: ['domainNames'], message: 'Wildcard certificates require DNS-01.' });
  });
}
export function defaultName(domains: readonly string[]): string {
  const [first] = domains;
  return first === undefined ? '' : (domains.length > 1 ? `${first} +${domains.length - 1}` : first).slice(0, 100);
}

function reveal(id: string): void { setTimeout(() => document.getElementById(id)?.scrollIntoView?.({ block: 'nearest' })); }

export function readPemFile(file: File): Promise<string> {
  if (file.size > 65536) return Promise.reject(new Error('PEM files must be at most 64 KiB.'));
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => typeof reader.result === 'string' ? resolve(reader.result) : reject(new Error('Could not read the PEM file.'));
    reader.onerror = () => reject(new Error('Could not read the PEM file.'));
    reader.onabort = () => reject(new Error('PEM file reading was cancelled.'));
    reader.readAsText(file);
  });
}

@Component({
  selector: 'app-certificate-request', standalone: true,
  imports: [TranslatePipe, ReactiveFormsModule, RouterLink, AcmeBannerComponent, ApplyResultComponent, ButtonComponent, DialogComponent, DomainInputComponent, IconComponent],
  templateUrl: './certificate-request.html', styleUrl: './certificates.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class CertificateRequestComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); private readonly transport = inject(CertificateTransport); private readonly router = inject(Router);
  private readonly confirm = inject(ConfirmService); private readonly toasts = inject(ToastService); private readonly changes = inject(CertificateChanges);
  readonly permissions = new ResourcePermissions(); readonly state = new ResourceState(); readonly loading = new ActionState(); readonly files = new ActionState();
  readonly dialogTitle: TranslationKey = 'Add certificate';
  readonly acmePaths = requestPaths.slice(0, 2); readonly uploadPaths = requestPaths.slice(2);
  readonly path = signal<RequestPath>('http-01'); readonly step = signal<1 | 2>(1); readonly acmeReady = signal(false);
  readonly isAcme = computed(() => this.path() === 'http-01' || this.path() === 'dns-01');
  readonly option = computed(() => requestPaths.find(option => option.id === this.path()) ?? requestPaths[0]!);
  readonly subtitle = computed(() => this.step() === 1 ? message('Step 1 of 2 · Choose how to get the certificate') : message('Step 2 of 2 · {value1}', { value1: message(this.option().title) }));
  readonly submitLabel = computed((): TranslationKey => this.isAcme() ? 'Request certificate' : this.path() === 'client_ca' ? 'Upload client CA' : 'Upload certificate');
  readonly credentials = signal<DnsCredential[]>([]); readonly result = signal<Certificate | null>(null);
  readonly submitted = signal(false); readonly elapsed = signal<number | null>(null);
  readonly failedApply = computed((): ApplyResult | null => { const apply = this.state.apply(); return apply && (apply.status === 'failed' || apply.status === 'rolled_back') ? apply : null; });
  readonly form = createCertificateForm(); readonly errorFor = fieldError; readonly schema = certificateFormSchema(() => this.path());
  readonly statusLabel = statusLabel;
  readonly dialog = viewChild(DialogComponent);
  private autoName = ''; private abandoned = false;
  readonly canClose = async (): Promise<boolean> => {
    if (this.state.busy()) return this.confirm.ask({ title: 'Stop waiting?', message: 'The request keeps running on the server. Refresh the certificate list later to see the result.', confirmLabel: 'Close anyway' });
    if (this.result() || !this.form.dirty) return true;
    return this.confirm.ask({ title: 'Discard changes?', message: 'This certificate is not saved yet.', confirmLabel: 'Discard changes' });
  };
  constructor() {
    watchForm(this.form); this.form.setValidators(zodValidator(this.schema)); this.form.updateValueAndValidity();
    this.form.controls.domainNames.valueChanges.pipe(takeUntilDestroyed()).subscribe(domains => {
      const name = this.form.controls.name;
      if (!this.isAcme() || (name.value !== '' && name.value !== this.autoName)) return;
      this.autoName = defaultName(domains); name.setValue(this.autoName);
    });
    void this.load();
  }
  load(): Promise<void> { return this.loading.run(async () => this.credentials.set((await fetchAll(this.api, '/dns-credentials', DnsCredentialSchema)).filter(item => this.permissions.canEdit(item)))); }
  choose(path: RequestPath): void {
    this.path.set(path); this.result.set(null); this.submitted.set(false);
    if (path === 'dns-01' && this.form.controls.dnsCredentialId.value === null && this.credentials().length === 1) this.form.controls.dnsCredentialId.setValue(this.credentials()[0]?.id ?? null);
    this.form.updateValueAndValidity(); this.step.set(2);
  }
  next(): void { this.choose(this.path()); }
  back(): void { if (!this.state.busy()) { this.step.set(1); this.submitted.set(false); this.state.error.set(''); } }
  readFile(event: Event, field: PemField): Promise<void> {
    const input = event.target as HTMLInputElement, file = input.files?.[0];
    if (!file) return Promise.resolve();
    return this.files.run(async () => { const value = await readPemFile(file); const control = this.form.get(field); control?.setValue(value); control?.markAsTouched(); control?.markAsDirty(); input.value = ''; });
  }
  clear(field: PemField): void { const control = this.form.get(field); control?.setValue(''); control?.markAsDirty(); }
  submitDisabled(): boolean { return !this.permissions.writable() || this.state.busy() || this.files.busy() || (this.isAcme() && !this.acmeReady()); }
  submit(): Promise<void> {
    if (!this.permissions.writable() || this.step() !== 2 || (this.isAcme() && !this.acmeReady()) || this.files.busy() || this.result()) return Promise.resolve();
    this.submitted.set(true);
    return this.state.run(async () => {
      const body = this.schema.parse(this.form.getRawValue());
      const startedAt = Date.now(), timer = this.isAcme() ? setInterval(() => this.elapsed.set(Math.round((Date.now() - startedAt) / 1000)), 1000) : undefined;
      if (timer !== undefined) { this.elapsed.set(0); reveal('certificate-progress'); }
      try {
        const result = await this.transport.request(body);
        this.form.controls.certificatePem.reset(); this.form.controls.privateKeyPem.reset(); this.form.controls.chainPem.reset();
        this.changes.saved(result.item);
        if (result.apply.status === 'failed' || result.apply.status === 'rolled_back') this.state.report(result.apply);
        if (result.item.status !== 'issued') { this.result.set(result.item); reveal('certificate-result'); return; }
        this.form.markAsPristine(); this.toasts.show(message('Certificate {name} is ready.', { name: result.item.name }), 'success');
        if (!this.abandoned) this.dialog()?.close();
      } finally { if (timer !== undefined) clearInterval(timer); this.elapsed.set(null); }
    }, this.form);
  }
  closed(): void { this.abandoned = true; void this.router.navigate(['/certificates']); }
}
