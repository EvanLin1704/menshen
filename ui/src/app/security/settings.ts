import { I18nService, TranslatePipe, LocaleDatePipe } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, DOCUMENT, Injector, afterNextRender, inject, signal } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { CertificateSchema, GeoipMutationResponseSchema, GeoipStatusSchema, SettingsMutationResponseSchema, SettingsPatchSchema, SettingsSchema, TrustedProxiesMutationResponseSchema, TrustedProxiesStatusSchema, z } from '@npc/shared';
import type { Certificate, GeoipStatus, SecuritySettings, TrustedProxiesStatus } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, punycodeDomain, zodValidator } from '../core/forms/zod-validator';
import { certificateCovers } from '../hosts/certificate-selection';
import { FormErrorsComponent, watchForm } from '../hosts/form-errors';
import { fetchAll, ResourcePermissions, ResourceState } from '../hosts/resource-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { ButtonComponent } from '../ui/button/button';
import { IconComponent } from '../ui/icon/icon';
import { paranoiaLevels } from './waf-categories';

const text = () => new FormControl('', { nonNullable: true });
const check = (value = false) => new FormControl(value, { nonNullable: true });
export const cidrLines = (value: string): string[] => value.split(/[\s,]+/).filter(Boolean);
export function createSecurityForm() {
  return new FormGroup({ security: new FormGroup({
    paranoiaLevel: new FormControl<number | null>(1), appsecFailureAction: new FormControl('passthrough', { nonNullable: true }), appsecBodyLimitBytes: new FormControl<number | null>(1048576),
    communityBlocklist: check(), consoleEnrolKey: text(), clearConsoleKey: check(),
    proxyProtocolIn: check(), privacyLogging: check(), passkeyLogin: check(true),
    captchaEnabled: check(), captcha: new FormGroup({ provider: new FormControl('turnstile', { nonNullable: true }), siteKey: text() }), captchaSecretKey: text(), clearCaptchaKey: check(),
    trustedProxies: new FormGroup({ manual: text(), cloudflare: check() }), geoip: new FormGroup({ enabled: check() }),
    adminHost: new FormGroup({ enabled: check(), domainName: text(), certificateId: new FormControl<number | null>(null), allowCidrs: text(), clientCaCertificateId: new FormControl<number | null>(null), http3: check() }),
  }) });
}
type FormValue = ReturnType<ReturnType<typeof createSecurityForm>['getRawValue']>;
type SecurityValue = FormValue['security'];
interface Section { readonly fields: readonly (keyof SecurityValue)[]; readonly patch: (value: SecurityValue) => object }
const engine: Section = { fields: ['paranoiaLevel', 'appsecFailureAction', 'appsecBodyLimitBytes'], patch: s => ({ paranoiaLevel: s.paranoiaLevel, appsecFailureAction: s.appsecFailureAction, appsecBodyLimitBytes: s.appsecBodyLimitBytes }) };
const captcha: Section = { fields: ['captchaEnabled', 'captcha', 'captchaSecretKey', 'clearCaptchaKey'], patch: s => ({ captcha: s.captchaEnabled ? s.captcha : null, ...(s.clearCaptchaKey ? { captchaSecretKey: null } : s.captchaSecretKey ? { captchaSecretKey: s.captchaSecretKey } : {}) }) };
const community: Section = { fields: ['communityBlocklist', 'consoleEnrolKey', 'clearConsoleKey'], patch: s => ({ communityBlocklist: s.communityBlocklist, ...(s.clearConsoleKey ? { consoleEnrolKey: null } : s.consoleEnrolKey ? { consoleEnrolKey: s.consoleEnrolKey } : {}) }) };
const trustedProxies: Section = { fields: ['trustedProxies'], patch: s => ({ trustedProxies: { ...s.trustedProxies, manual: cidrLines(s.trustedProxies.manual) } }) };
const geoip: Section = { fields: ['geoip'], patch: s => ({ geoip: s.geoip }) };
const proxyProtocol: Section = { fields: ['proxyProtocolIn'], patch: s => ({ proxyProtocolIn: s.proxyProtocolIn }) };
const privacy: Section = { fields: ['privacyLogging'], patch: s => ({ privacyLogging: s.privacyLogging }) };
const adminHost: Section = { fields: ['adminHost'], patch: s => ({ adminHost: { ...s.adminHost, domainName: s.adminHost.domainName ? punycodeDomain(s.adminHost.domainName) : null, allowCidrs: cidrLines(s.adminHost.allowCidrs) } }) };
const signIn: Section = { fields: ['passkeyLogin'], patch: s => ({ passkeyLogin: s.passkeyLogin }) };
export type SettingsPage = 'waf' | 'crowdsec' | 'visitor-ip' | 'admin';
const pageSections: Record<SettingsPage, readonly Section[]> = { waf: [engine, captcha], crowdsec: [community], 'visitor-ip': [trustedProxies, proxyProtocol, geoip, privacy], admin: [adminHost, signIn] };
export function securityPatch(page: SettingsPage, value: FormValue, changed: (field: keyof SecurityValue) => boolean = () => true): unknown {
  const all = new Map(Object.entries(pageSections)).get(page) ?? [], edited = all.filter(section => section.fields.some(changed));
  return { security: Object.assign({}, ...(edited.length ? edited : all).map(section => section.patch(value.security))) as object };
}

export { paranoiaLevels } from './waf-categories';

@Component({
  selector: 'app-security-settings', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ReactiveFormsModule, RouterLink, FormErrorsComponent, ApplyResultComponent, ButtonComponent, IconComponent],
  templateUrl: './settings.html', styleUrls: ['./security.css', './settings.css'], changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SecuritySettingsComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); private readonly route = inject(ActivatedRoute).snapshot; private readonly injector = inject(Injector); private readonly document = inject(DOCUMENT);
  readonly page = this.route.data['page'] as SettingsPage;
  readonly permissions = new ResourcePermissions(); readonly loading = new ActionState(); readonly state = new ResourceState();
  readonly loaded = signal(false); readonly geo = signal<GeoipStatus | null>(null); readonly proxies = signal<TrustedProxiesStatus | null>(null); readonly certificates = signal<Certificate[]>([]);
  readonly updating = signal<'geoip' | 'trusted-proxies' | null>(null); readonly paranoiaLevels = paranoiaLevels; readonly errorFor = fieldError;
  readonly form = createSecurityForm(); readonly fields = this.form.controls.security.controls;
  readonly schema = z.unknown().transform(value => securityPatch(this.page, value as FormValue)).pipe(SettingsPatchSchema);
  private last: SecuritySettings | null = null;
  constructor() { watchForm(this.form); this.form.setValidators(zodValidator(this.schema)); this.form.updateValueAndValidity(); void this.load(); }
  bytes(value: number | null): string {
    if (value === null || !Number.isFinite(value)) return '—';
    const [unit, size] = value >= 1_048_576 ? ['MiB', 1_048_576] : value >= 1024 ? ['KiB', 1024] : ['B', 1];
    return `${this.i18n.number(value / size, { maximumFractionDigits: 2 })} ${unit}`;
  }
  revert(): void { if (this.last) this.populate(this.last); }
  load(): Promise<void> { return this.loading.run(async () => {
    const [settings, certificates, geo, proxies] = await Promise.all([
      this.api.get('/settings', SettingsSchema), this.page === 'admin' ? fetchAll(this.api, '/certificates', CertificateSchema) : Promise.resolve([]),
      this.page === 'visitor-ip' ? this.api.get('/security/geoip', GeoipStatusSchema) : Promise.resolve(null),
      this.page === 'visitor-ip' ? this.api.get('/security/trusted-proxies', TrustedProxiesStatusSchema) : Promise.resolve(null),
    ]);
    this.populate(settings.security); this.certificates.set(certificates); this.geo.set(geo); this.proxies.set(proxies);
    if (!this.permissions.admin()) this.form.disable();
    this.loaded.set(true);
    const target = this.route.fragment;
    if (target) afterNextRender(() => { const section = this.document.getElementById(target); if (typeof section?.scrollIntoView === 'function') section.scrollIntoView({ block: 'start' }); }, { injector: this.injector });
  }); }
  private populate(settings: SecuritySettings): void {
    this.last = settings;
    this.form.controls.security.reset({
      ...settings, trustedProxies: { manual: settings.trustedProxies.manual.join('\n'), cloudflare: settings.trustedProxies.cloudflare },
      adminHost: { ...settings.adminHost, domainName: settings.adminHost.domainName ?? '', allowCidrs: settings.adminHost.allowCidrs.join('\n') },
      captchaEnabled: settings.captcha !== null, captcha: settings.captcha ?? { provider: 'turnstile', siteKey: '' }, captchaSecretKey: '', consoleEnrolKey: '', clearCaptchaKey: false, clearConsoleKey: false,
    });
  }
  serverCertificates(): Certificate[] {
    return this.certificates().filter(item => item.kind === 'server' && item.status === 'issued' && certificateCovers(item, [punycodeDomain(this.fields.adminHost.controls.domainName.value)]));
  }
  clientCas(): Certificate[] { return this.certificates().filter(item => item.kind === 'client_ca' && item.status === 'issued'); }
  missingServerSelection(): boolean { const id = this.fields.adminHost.controls.certificateId.value; return id !== null && !this.serverCertificates().some(item => item.id === id); }
  missingCaSelection(): boolean { const id = this.fields.adminHost.controls.clientCaCertificateId.value; return id !== null && !this.clientCas().some(item => item.id === id); }
  certificateWarning(): string {
    const host = this.fields.adminHost.getRawValue();
    if (host.certificateId !== null && !this.serverCertificates().some(item => item.id === host.certificateId)) return 'Select an issued server certificate covering the admin domain, or clear the selection.';
    if (host.clientCaCertificateId !== null && !this.clientCas().some(item => item.id === host.clientCaCertificateId)) return 'Select an issued client CA, or clear the selection.';
    return '';
  }
  blockedByCertificate(): boolean { return this.page === 'admin' && (this.fields.adminHost.dirty || !this.form.dirty) && this.certificateWarning() !== ''; }
  save(): Promise<void> {
    if (!this.loaded() || !this.permissions.admin() || this.blockedByCertificate()) return Promise.resolve();
    return this.state.run(async () => {
      const body = SettingsPatchSchema.parse(securityPatch(this.page, this.form.getRawValue(), field => this.form.get(['security', field])?.dirty === true));
      try {
        const result = await this.api.patch('/settings', SettingsMutationResponseSchema, body);
        this.populate(result.item.security); this.state.report(result.apply);
        if (this.page === 'visitor-ip') {
          const [geo, proxies] = await Promise.all([this.api.get('/security/geoip', GeoipStatusSchema), this.api.get('/security/trusted-proxies', TrustedProxiesStatusSchema)]);
          this.geo.set(geo); this.proxies.set(proxies);
        }
      } finally { this.fields.captchaSecretKey.reset(); this.fields.consoleEnrolKey.reset(); }
    }, this.form);
  }
  update(target: 'geoip' | 'trusted-proxies'): Promise<void> {
    if (!this.loaded() || !this.permissions.admin()) return Promise.resolve();
    if (this.state.busy()) return Promise.resolve();
    this.updating.set(target);
    return this.state.run(async () => {
      if (target === 'geoip') { const result = await this.api.post('/security/geoip/update', GeoipMutationResponseSchema, undefined, { timeoutMs: 190_000 }); this.geo.set(result.item); this.state.report(result.apply); }
      if (target === 'trusted-proxies') { const result = await this.api.post('/security/trusted-proxies/refresh', TrustedProxiesMutationResponseSchema, undefined, { timeoutMs: 60_000 }); this.proxies.set(result.item); this.state.report(result.apply); }
    }).finally(() => this.updating.set(null));
  }
}
