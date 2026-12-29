import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import type { Translation } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormArray, FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { ActivatedRoute, Router, RouterLink } from '@angular/router';
import { AccessListSchema, CertificateSchema, CountryCode, DnsCredentialSchema, HealthCheckPath, LocationInputSchema, NotificationsStatusSchema, SettingsMutationResponseSchema, SettingsSchema, mutationResponseSchema, z } from '@npc/shared';
import type { AccessList, Certificate, DnsCredential, LocationInput, Settings } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, punycodeDomain, zodValidator } from '../core/forms/zod-validator';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { TabsComponent } from '../ui/tabs/tabs';
import type { TabItem } from '../ui/tabs/tabs';
import { ToastService } from '../ui/toast/toast.service';
import { CertificateTransport } from '../certificates/certificate-transport';
import { CountryPickerComponent } from './country-picker';
import { HostChanges } from './host-changes';
import { WafExclusionsComponent } from '../security/waf-exclusions';
import { paranoiaLevels, thresholdPresets, wafCategories } from '../security/waf-categories';
import { DomainInputComponent } from './domain-input';
import { FormErrorsComponent, watchForm } from './form-errors';
import { hostDefinition } from './host-model';
import { certificateCovers } from './certificate-selection';
export { certificateCovers } from './certificate-selection';
import type { Host, HostKind } from './host-model';
import { fetchAll, ResourcePermissions, ResourceState } from './resource-state';

const text = (value = '') => new FormControl(value, { nonNullable: true });
const check = (value = false) => new FormControl(value, { nonNullable: true });
export function locationGroup(value?: LocationInput) {
  return new FormGroup({ path: text(value?.path ?? '/'), forwardScheme: text(value?.forwardScheme ?? 'http'), forwardHost: text(value?.forwardHost ?? ''), forwardPort: new FormControl<number | null>(value?.forwardPort ?? 80), advancedConfig: text(value?.advancedConfig ?? '') }, { validators: zodValidator(LocationInputSchema) });
}
export function createHostForm() {
  return new FormGroup({
    domainNames: new FormControl<string[]>([], { nonNullable: true }),
    forwardScheme: text('http'), forwardHost: text(), forwardPort: new FormControl<number | null>(80),
    forwardDomainName: text(), forwardHttpCode: new FormControl<number | null>(301), preservePath: check(true),
    certificateId: new FormControl<number | null>(null), sslForced: check(), http3: check(), hstsEnabled: check(), hstsSubdomains: check(),
    allowWebsocketUpgrade: check(), blockExploits: check(), cachingEnabled: check(), accessListId: new FormControl<number | null>(null),
    advancedConfig: text(), enabled: check(true), locations: new FormArray<ReturnType<typeof locationGroup>>([]),
    incomingPort: new FormControl<number | null>(8080), forwardingHost: text(), forwardingPort: new FormControl<number | null>(80), tcpForwarding: check(true), udpForwarding: check(),
    wafMode: text('off'), wafRemediation: text('ban'), wafBodyInspection: check(true), rateLimitPreset: text('off'),
    wafParanoiaLevel: new FormControl<number | null>(null), wafDisabledCategories: new FormControl<string[]>([], { nonNullable: true }), wafAnomalyThreshold: new FormControl<number | null>(null),
    headerPreset: text('basic'), customCsp: text(), hstsPreload: check(), geoMode: text('off'), geoCountries: new FormControl<string[]>([], { nonNullable: true }),
    forwardAuthUrl: text(), clientCaCertificateId: new FormControl<number | null>(null),
    allowedSources: text(), crowdsecBans: check(true),
    healthCheck: check(), healthCheckPath: text('/'),
  });
}
type HostFormValue = ReturnType<ReturnType<typeof createHostForm>['getRawValue']>;
export const sourceLines = (value: string): string[] => value.split(/[\s,]+/).map(item => item.trim()).filter(Boolean);
const healthCheckPath = (value: HostFormValue): string => value.healthCheck || HealthCheckPath.safeParse(value.healthCheckPath).success ? value.healthCheckPath : '/';
export function hostBody(kind: HostKind, value: HostFormValue): unknown {
  if (kind === 'streams') return { incomingPort: value.incomingPort, forwardingHost: value.forwardingHost, forwardingPort: value.forwardingPort, tcpForwarding: value.tcpForwarding, udpForwarding: value.udpForwarding, enabled: value.enabled,
    allowedSources: sourceLines(value.allowedSources), crowdsecBans: value.crowdsecBans, geoMode: value.geoMode, geoCountries: value.geoCountries, healthCheck: value.tcpForwarding && value.healthCheck };
  const common = { domainNames: value.domainNames.map(punycodeDomain), certificateId: value.certificateId, sslForced: value.sslForced, http3: value.http3, hstsEnabled: value.hstsEnabled, hstsSubdomains: value.hstsSubdomains, advancedConfig: value.advancedConfig, enabled: value.enabled,
    wafMode: value.wafMode, headerPreset: value.headerPreset, customCsp: value.headerPreset === 'custom' ? value.customCsp : '', hstsPreload: value.hstsEnabled && value.hstsSubdomains && value.hstsPreload, geoMode: value.geoMode, geoCountries: value.geoCountries };
  if (kind === '404') return common;
  if (kind === 'redirection') return { ...common, forwardScheme: value.forwardScheme, forwardDomainName: value.forwardDomainName, forwardHttpCode: value.forwardHttpCode, preservePath: value.preservePath, blockExploits: value.blockExploits };
  return { ...common, forwardScheme: value.forwardScheme, forwardHost: value.forwardHost, forwardPort: value.forwardPort, allowWebsocketUpgrade: value.allowWebsocketUpgrade, blockExploits: value.blockExploits, cachingEnabled: value.cachingEnabled, accessListId: value.accessListId, locations: value.locations,
    wafRemediation: value.wafRemediation, wafBodyInspection: value.wafBodyInspection, wafParanoiaLevel: value.wafParanoiaLevel, wafDisabledCategories: value.wafDisabledCategories, wafAnomalyThreshold: value.wafAnomalyThreshold, rateLimitPreset: value.rateLimitPreset, forwardAuthUrl: value.forwardAuthUrl || null, clientCaCertificateId: value.clientCaCertificateId, proxyProtocolOut: false,
    healthCheck: value.healthCheck, healthCheckPath: healthCheckPath(value) };
}
type HostTab = 'details' | 'locations' | 'tls' | 'security' | 'advanced' | 'exclusions';
const tabFields = new Map<HostTab, readonly string[]>(Object.entries({
  details: ['domainNames', 'forwardScheme', 'forwardHost', 'forwardPort', 'accessListId', 'forwardDomainName', 'forwardHttpCode', 'incomingPort', 'forwardingHost', 'forwardingPort', 'healthCheck', 'healthCheckPath'],
  locations: ['locations'], tls: ['certificateId'], security: ['forwardAuthUrl', 'customCsp', 'geoCountries', 'wafRemediation', 'wafParanoiaLevel', 'wafDisabledCategories', 'wafAnomalyThreshold', 'allowedSources'], advanced: ['advancedConfig'], exclusions: [],
}) as [HostTab, readonly string[]][]);

@Component({
  selector: 'app-host-form', standalone: true,
  imports: [TranslatePipe, ReactiveFormsModule, RouterLink, ApplyResultComponent, ButtonComponent, CountryPickerComponent, DialogComponent, DomainInputComponent, FormErrorsComponent, IconComponent, TabsComponent, WafExclusionsComponent],
  templateUrl: './host-form.html', styleUrl: './host-form.css', changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '(window:focus)': 'recheckChannels()' },
})
export class HostFormComponent {
  readonly i18n = inject(I18nService);
  private readonly route = inject(ActivatedRoute); private readonly router = inject(Router); private readonly api = inject(ApiClient);
  private readonly confirm = inject(ConfirmService); private readonly toasts = inject(ToastService); private readonly changes = inject(HostChanges); private readonly transport = inject(CertificateTransport);
  readonly kind = this.route.snapshot.data['kind'] as HostKind;
  readonly definition = hostDefinition(this.kind);
  readonly id = signal<number | null>(this.route.snapshot.paramMap.has('id') ? Number(this.route.snapshot.paramMap.get('id')) : null);
  readonly permissions = new ResourcePermissions(); readonly state = new ResourceState(); readonly loading = new ActionState();
  readonly loaded = signal(false); readonly editable = signal(false); readonly adminRequired = signal(false);
  readonly certificates = signal<Certificate[]>([]); readonly accessLists = signal<AccessList[]>([]);
  readonly captchaConfigured = signal(false); readonly canEditExclusions = signal(false); readonly countryCodes = CountryCode.options;
  readonly checkable = this.kind === 'proxy' || this.kind === 'streams'; readonly channelsEnabled = signal<number | null>(null);
  readonly globalParanoia = signal<number | null>(null); readonly customThreshold = signal(false);
  readonly paranoiaLevels = paranoiaLevels; readonly wafCategories = wafCategories; readonly thresholdPresets = thresholdPresets;
  readonly form = createHostForm(); readonly errorFor = fieldError;
  readonly schema = z.unknown().transform(value => hostBody(this.kind, value as HostFormValue)).pipe(this.definition.input);
  readonly tab = signal<HostTab>('details');
  readonly dialog = viewChild(DialogComponent);
  readonly requestNew = signal(false); readonly dnsChallenge = signal(false); readonly dnsCredentialId = signal<number | null>(null);
  readonly dnsCredentials = signal<DnsCredential[]>([]); readonly acme = signal<Settings['acme'] | null>(null);
  readonly acmeEmail = signal(''); readonly issuing = signal<{ readonly startedAt: number; readonly elapsed: number } | null>(null);
  readonly certificateError = signal(''); readonly submitted = signal(false); private abandoned = false;
  private readonly version = signal(0);
  readonly title = computed(() => this.id() === null ? ({ proxy: 'Add proxy host', redirection: 'Add redirection host', '404': 'Add 404 host', streams: 'Add stream' } as const)[this.kind] : ({ proxy: 'Edit proxy host', redirection: 'Edit redirection host', '404': 'Edit 404 host', streams: 'Edit stream' } as const)[this.kind]);
  readonly subtitle = computed(() => { this.version(); const domains = this.form.controls.domainNames.value; return this.id() === null ? '' : this.kind === 'streams' ? this.i18n.t('Port {port}', { port: this.form.controls.incomingPort.value ?? '' }) : domains.join(', '); });
  readonly tabs = computed((): TabItem[] => {
    this.version();
    const invalid = (tab: HostTab) => (tabFields.get(tab) ?? []).some(path => !!fieldError(this.form, path)) || (tab === 'locations' && this.form.controls.locations.controls.some(group => group.touched && group.invalid)) || (tab === 'tls' && !!this.certificateError());
    return [
      { id: 'details', label: this.kind === 'streams' ? 'Stream' : 'Details (tab)', invalid: invalid('details') },
      { id: 'locations', label: 'Custom locations', hidden: this.kind !== 'proxy', count: this.form.controls.locations.length || null, invalid: invalid('locations') },
      { id: 'tls', label: 'TLS', hidden: this.kind === 'streams', invalid: invalid('tls') },
      { id: 'security', label: 'Security', invalid: invalid('security') },
      { id: 'advanced', label: 'Advanced', hidden: this.kind === 'streams' || !this.permissions.admin(), invalid: invalid('advanced') },
      { id: 'exclusions', label: 'WAF exclusions', hidden: this.kind !== 'proxy' || this.id() === null },
    ];
  });
  readonly acmeReady = computed(() => !!this.acme()?.email && !!this.acme()?.tosAcceptedAt);
  readonly wildcard = computed(() => { this.version(); return this.form.controls.domainNames.value.some(domain => domain.startsWith('*.')); });
  readonly canClose = async (): Promise<boolean> => {
    if (this.issuing()) return this.confirm.ask({ title: 'Stop waiting?', message: 'The certificate request keeps running on the server, but this host is not saved yet.', confirmLabel: 'Close anyway' });
    if (!this.form.dirty || this.state.busy()) return !this.state.busy();
    return this.confirm.ask({ title: 'Discard changes?', message: 'Your changes to this host are not saved.', confirmLabel: 'Discard changes' });
  };
  constructor() {
    watchForm(this.form);
    this.form.events.subscribe(() => this.version.update(value => value + 1));
    this.form.setValidators(zodValidator(this.schema)); this.form.updateValueAndValidity();
    if (this.kind === 'streams') this.form.controls.tcpForwarding.valueChanges.pipe(takeUntilDestroyed()).subscribe(() => this.limitHealthCheck());
    void this.load(); void this.loadChannels();
  }
  load(): Promise<void> { return this.loading.run(async () => {
    const [certificates, lists, host, settings, credentials] = await Promise.all([
      this.kind === 'streams' ? Promise.resolve([]) : fetchAll(this.api, '/certificates', CertificateSchema),
      this.kind === 'proxy' ? fetchAll(this.api, '/access-lists', AccessListSchema) : Promise.resolve([]),
      this.id() === null ? Promise.resolve(null) : this.api.get(`${this.definition.path}/${this.id()}`, this.definition.schema),
      this.kind === 'streams' ? Promise.resolve(null) : this.api.get('/settings', SettingsSchema).catch(() => null),
      this.kind === 'streams' ? Promise.resolve([]) : fetchAll(this.api, '/dns-credentials', DnsCredentialSchema).catch(() => []),
    ]);
    this.certificates.set(certificates); this.accessLists.set(lists); this.dnsCredentials.set(credentials);
    this.acme.set(settings?.acme ?? null); this.acmeEmail.set(settings?.acme.email ?? this.permissions.session.user()?.email ?? '');
    this.captchaConfigured.set(settings?.security.captcha !== null && settings?.security.captcha !== undefined);
    this.globalParanoia.set(settings?.security.paranoiaLevel ?? null);
    this.canEditExclusions.set(host ? this.permissions.canEdit(host) : this.permissions.writable());
    if (host) this.populate(host);
    const snippets = host && 'advancedConfig' in host && (host.advancedConfig !== '' || ('locations' in host && host.locations.some(location => location.advancedConfig !== '')));
    this.adminRequired.set(!!snippets && !this.permissions.admin());
    this.editable.set((host ? this.permissions.canEdit(host) : this.permissions.writable()) && !this.adminRequired());
    if (!this.editable()) this.form.disable();
    this.loaded.set(true);
  }); }
  private async loadChannels(): Promise<void> {
    if (!this.checkable) return;
    try { this.channelsEnabled.set((await this.api.get('/notifications/status', NotificationsStatusSchema, { background: true })).channelsEnabled); } catch { }
  }
  recheckChannels(): void { if (this.channelsEnabled() === 0) void this.loadChannels(); }
  private limitHealthCheck(): void {
    const { tcpForwarding, healthCheck } = this.form.controls;
    if (tcpForwarding.disabled) return;
    if (tcpForwarding.value) healthCheck.enable(); else { healthCheck.setValue(false); healthCheck.disable(); }
  }
  private populate(host: Host): void {
    if ('forwardAuthUrl' in host) this.form.patchValue({ ...host, forwardAuthUrl: host.forwardAuthUrl ?? '' });
    else if ('allowedSources' in host) this.form.patchValue({ ...host, allowedSources: host.allowedSources.join('\n') });
    else this.form.patchValue(host);
    this.form.controls.locations.clear();
    if ('locations' in host) host.locations.forEach(location => this.form.controls.locations.push(locationGroup(location)));
    this.customThreshold.set(false);
    this.form.markAsPristine();
  }
  categoryChecked(key: string): boolean { this.version(); return !this.form.controls.wafDisabledCategories.value.includes(key); }
  toggleCategory(key: string): void {
    const control = this.form.controls.wafDisabledCategories;
    if (control.disabled) return;
    const disabled = control.value.includes(key) ? control.value.filter(item => item !== key) : [...control.value, key];
    control.setValue(wafCategories.map(item => item.key).filter(item => disabled.includes(item))); control.markAsDirty(); control.markAsTouched();
  }
  disabledCategoryNames(): string { this.version(); return this.i18n.list(wafCategories.filter(item => !this.categoryChecked(item.key)).map(item => this.i18n.t(item.name))); }
  thresholdPreset(): number | null | 'custom' {
    this.version(); const value = this.form.controls.wafAnomalyThreshold.value;
    return this.customThreshold() || !thresholdPresets.some(([preset]) => preset === value) ? 'custom' : value;
  }
  setThreshold(value: number | null | 'custom'): void {
    const control = this.form.controls.wafAnomalyThreshold;
    if (control.disabled) return;
    this.customThreshold.set(value === 'custom');
    if (value !== 'custom') control.setValue(value); else if (control.value === null) control.setValue(5);
    control.markAsDirty(); control.markAsTouched();
  }
  inheritLabel(): string {
    const level = this.globalParanoia();
    return level === null ? this.i18n.t('Follow the global level') : this.i18n.t('Follow the global level (level {level})', { level });
  }
  matchingCertificates(): Certificate[] { return this.certificates().filter(certificate => certificate.kind === 'server' && certificate.status === 'issued' && certificateCovers(certificate, this.form.controls.domainNames.value.map(punycodeDomain))); }
  clientCas(): Certificate[] { return this.certificates().filter(certificate => certificate.kind === 'client_ca' && certificate.status === 'issued'); }
  unavailableCaSelection(): boolean { const id = this.form.controls.clientCaCertificateId.value; return id !== null && !this.clientCas().some(item => item.id === id); }
  certificateChoice(): string { return this.requestNew() ? 'new' : this.form.controls.certificateId.value === null ? '' : String(this.form.controls.certificateId.value); }
  chooseCertificate(value: string): void {
    this.requestNew.set(value === 'new'); this.certificateError.set('');
    this.form.controls.certificateId.setValue(value === '' || value === 'new' ? null : Number(value)); this.form.controls.certificateId.markAsDirty();
    if (value === 'new') { this.dnsChallenge.set(this.wildcard()); if (!this.form.controls.sslForced.value && this.id() === null) this.form.patchValue({ sslForced: true, http3: true }); }
  }
  setDnsChallenge(on: boolean): void { this.dnsChallenge.set(on); if (on && this.dnsCredentialId() === null) this.dnsCredentialId.set(this.dnsCredentials()[0]?.id ?? null); }
  newCertificateProblem(): string {
    if (!this.requestNew()) return '';
    if (!this.form.controls.domainNames.value.length) return 'Add at least one domain name on the Details tab first.';
    if (this.wildcard() && !this.dnsChallenge()) return 'Wildcard domains need the DNS challenge.';
    if (this.dnsChallenge() && this.dnsCredentialId() === null) return 'Add a Cloudflare DNS credential on the Certificates page first.';
    if (!this.acmeReady() && !this.permissions.admin()) return 'An administrator must set the ACME email in Settings first.';
    if (!this.acmeReady() && !z.email().safeParse(this.acmeEmail().trim()).success) return 'Enter a valid email address for Let’s Encrypt.';
    return '';
  }
  sourcesError(): Translation {
    if (!this.form.controls.allowedSources.touched) return '';
    const issues = this.form.errors?.['zod'] as { path: PropertyKey[]; message: string }[] | undefined;
    const issue = issues?.find(item => item.path[0] === 'allowedSources');
    if (!issue) return '';
    return typeof issue.path[1] === 'number' ? message('Line {line}: {message}', { line: issue.path[1] + 1, message: { key: issue.message, params: {} } }) : issue.message;
  }
  securityWarning(): string {
    if (this.kind !== 'proxy') return '';
    if (this.form.controls.wafRemediation.value === 'captcha' && !this.captchaConfigured()) return 'Captcha is not configured. Select ban or ask an administrator to configure captcha.';
    const ca = this.form.controls.clientCaCertificateId.value;
    return ca !== null && !this.clientCas().some(item => item.id === ca) ? 'Select an issued client CA or remove the client CA selection.' : '';
  }
  certificateWarning(): string {
    if (this.requestNew()) return '';
    const id = this.form.controls.certificateId.value;
    if (id === null) return this.form.controls.sslForced.value || this.form.controls.http3.value || this.form.controls.hstsEnabled.value ? 'Select a covering issued certificate before enabling TLS features.' : '';
    const certificate = this.certificates().find(item => item.id === id);
    return certificate?.kind === 'server' && certificate.status === 'issued' && certificateCovers(certificate, this.form.controls.domainNames.value.map(punycodeDomain)) ? '' : 'The selected certificate is not issued or its SANs do not cover all domain names. Select another certificate or remove TLS.';
  }
  unavailableSelection(): boolean { const id = this.form.controls.certificateId.value; return id !== null && !this.matchingCertificates().some(item => item.id === id); }
  addLocation(): void { if (this.form.controls.locations.length < 100 && this.editable()) { this.form.controls.locations.push(locationGroup()); this.form.controls.locations.markAsDirty(); } }
  removeLocation(index: number): void { if (this.editable()) { this.form.controls.locations.removeAt(index); this.form.controls.locations.markAsDirty(); } }
  moveLocation(index: number, direction: number): void {
    const locations = this.form.controls.locations, target = index + direction;
    if (!this.editable() || target < 0 || target >= locations.length) return;
    const location = locations.at(index); locations.removeAt(index); locations.insert(target, location); locations.markAsDirty();
  }
  saveDisabled(): boolean { return !this.editable() || this.state.busy(); }
  save(): Promise<void> {
    this.form.controls.domainNames.setValue(this.form.controls.domainNames.value.map(punycodeDomain));
    if (!this.editable()) return Promise.resolve();
    this.submitted.set(true);
    if (this.form.invalid) {
      this.form.markAllAsTouched(); this.version.update(value => value + 1);
      const first = this.tabs().find(tab => tab.invalid && !tab.hidden);
      if (first) this.tab.set(first.id as HostTab);
      return Promise.resolve();
    }
    if (this.kind !== 'streams' && this.certificateWarning()) { this.tab.set('tls'); return Promise.resolve(); }
    if (this.securityWarning()) { this.tab.set('security'); return Promise.resolve(); }
    if (this.newCertificateProblem()) { this.tab.set('tls'); return Promise.resolve(); }
    return this.state.run(async () => {
      if (this.requestNew()) { await this.issueCertificate(); if (this.abandoned) return; }
      const body = this.schema.parse(this.form.getRawValue());
      const result = this.id() === null ? await this.api.post(this.definition.path, mutationResponseSchema(this.definition.schema), body) : await this.api.patch(`${this.definition.path}/${this.id()}`, mutationResponseSchema(this.definition.schema), body);
      this.state.report(result.apply); this.id.set(result.item.id); this.populate(result.item); this.changes.saved(this.kind, result.item);
      if (result.apply.status !== 'failed' && result.apply.status !== 'rolled_back') this.dialog()?.close();
    }, this.form);
  }
  private async issueCertificate(): Promise<void> {
    this.certificateError.set('');
    const domainNames = this.form.controls.domainNames.value.map(punycodeDomain);
    if (!this.acmeReady()) {
      const saved = await this.api.patch('/settings', SettingsMutationResponseSchema, { acme: { email: this.acmeEmail().trim(), tosAcceptedAt: new Date().toISOString() } });
      this.acme.set(saved.item.acme);
    }
    const startedAt = Date.now();
    this.issuing.set({ startedAt, elapsed: 0 });
    const timer = setInterval(() => this.issuing.set({ startedAt, elapsed: Math.round((Date.now() - startedAt) / 1000) }), 1000);
    try {
      const existing = this.certificates().find(item => item.provider === 'acme' && item.domainNames[0] === domainNames[0]);
      const sameNames = existing !== undefined && existing.domainNames.length === domainNames.length && domainNames.every(name => existing.domainNames.includes(name));
      let certificate: Certificate;
      if (existing && existing.status === 'issued' && certificateCovers(existing, domainNames)) certificate = existing;
      else if (existing && sameNames) certificate = (await this.transport.renew(existing.id)).item;
      else if (existing) throw new Error(this.i18n.t('Certificate “{name}” already uses {domain} as its first domain. Change or delete it on the Certificates page.', { name: existing.name, domain: domainNames[0] ?? '' }));
      else certificate = (await this.transport.request({ provider: 'acme', name: domainNames.length > 1 ? `${domainNames[0]} +${domainNames.length - 1}` : domainNames[0], challenge: this.dnsChallenge() ? 'dns-01' : 'http-01', domainNames, ...(this.dnsChallenge() && this.dnsCredentialId() !== null ? { dnsCredentialId: this.dnsCredentialId() } : {}) })).item;
      this.certificates.update(items => [...items.filter(item => item.id !== certificate.id), certificate]);
      if (certificate.status !== 'issued') {
        const reason = certificate.lastError ?? this.i18n.t('The certificate authority did not issue the certificate.');
        this.certificateError.set(reason); this.tab.set('tls');
        throw new Error(this.i18n.t('Let’s Encrypt did not issue the certificate: {reason}', { reason }));
      }
      this.requestNew.set(false);
      this.form.controls.certificateId.setValue(certificate.id);
      this.toasts.show(this.i18n.t('Certificate issued for {domains}.', { domains: domainNames.join(', ') }), 'success');
    } catch (error) {
      if (!this.certificateError()) { this.certificateError.set(error instanceof Error ? error.message : 'The certificate request failed.'); this.tab.set('tls'); }
      throw error;
    } finally { clearInterval(timer); this.issuing.set(null); }
  }
  closed(): void { this.abandoned = true; this.router.navigate(['/hosts', this.kind]).catch(() => false); }
}
