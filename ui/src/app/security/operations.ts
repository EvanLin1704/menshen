import { I18nService, TranslatePipe, message, LocaleDatePipe } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { AlertPageSchema, AlertQuerySchema, AllowlistEntryInputSchema, AllowlistEntrySchema, AllowlistsSchema, DecisionCreateSchema, DecisionPageSchema, DecisionQuerySchema, DecisionSchema, DecisionUnbanSchema, HubOperationResultSchema, HubStatusSchema, ProxyHostSchema, WafExclusionInputSchema, WafExclusionMutationResponseSchema, z } from '@npc/shared';
import type { Alert, Allowlist, Decision, HubItem, HubOperationResult, HubStatus, ProxyHost, WafExclusionInput } from '@npc/shared';
import { ApiClient, NoContentSchema } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, zodValidator } from '../core/forms/zod-validator';
import { FormErrorsComponent, watchForm } from '../hosts/form-errors';
import { fetchAll, LocalTable, ResourcePermissions, ResourceState } from '../hosts/resource-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { DataTableComponent } from '../ui/data-table/data-table';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { PaginationComponent } from '../ui/pagination/pagination';
import { ConfirmService } from '../ui/confirm/confirm';

const text = (value = '') => new FormControl(value, { nonNullable: true });
export function utc(value: string): string {
  const stamp = new Date(value); return Number.isNaN(stamp.valueOf()) ? value : stamp.toISOString();
}
const CRS_CONTROL_RULE = /^(90[01]\d{3}|949\d{3}|959\d{3}|980\d{3})$/;
export function ruleExclusion(rule: string): WafExclusionInput | null {
  const value = rule.replace(/^native_rule:/, '');
  const numeric = /^[1-9][0-9]*$/.test(value);
  if (numeric && CRS_CONTROL_RULE.test(value)) return null;
  const result = WafExclusionInputSchema.safeParse({ kind: numeric ? 'rule_id' : 'rule_name', value, note: '' }, { jitless: true });
  return result.success ? result.data : null;
}
export function nativeRuleIds(rules: readonly string[]): string[] {
  return [...new Set(rules.map(ruleExclusion).flatMap(item => item?.kind === 'rule_id' ? [item.value] : []))];
}
export function targetExclusion(target: string | null, ruleId: string | null): WafExclusionInput | null {
  if (!target) return null;
  const result = WafExclusionInputSchema.safeParse({ kind: 'target', ruleId, target, note: '' }, { jitless: true });
  return result.success ? result.data : null;
}
export const durationPresets: readonly (readonly [string, TranslationKey])[] = [['1h', '1 hour'], ['4h', '4 hours'], ['1d', '1 day'], ['7d', '7 days'], ['30d', '30 days']];
export const hubStatusLabels: Readonly<Record<HubItem['status'], TranslationKey>> = { installed: 'Installed', upgradable: 'Upgradable', disabled: 'Disabled', not_installed: 'Not installed', tainted: 'Tainted' };

@Component({
  selector: 'app-security-operations', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ReactiveFormsModule, FormErrorsComponent, ApplyResultComponent, BadgeComponent, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, PaginationComponent],
  templateUrl: './operations.html', styleUrls: ['./security.css', './operations.css'], changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SecurityOperationsComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); private readonly confirm = inject(ConfirmService); private readonly route = inject(ActivatedRoute); readonly page = this.route.snapshot.data['list'] as string;
  readonly permissions = new ResourcePermissions(); readonly loading = new ActionState(); readonly state = new ActionState(); readonly exclusion = new ResourceState();
  readonly editor = viewChild(DialogComponent); readonly notice = signal(''); readonly hubResult = signal<HubOperationResult | null>(null);
  readonly decisions = signal<Decision[]>([]); readonly alerts = signal<Alert[]>([]); readonly alertsTruncated = signal(false); readonly allowlists = signal<Allowlist[]>([]); readonly hosts = signal<ProxyHost[]>([]);
  readonly hostError = signal(''); readonly selectedHosts = signal<Record<number, number | null>>({}); readonly excluded = signal<string[]>([]);
  readonly targetScopes = signal<Record<number, string>>({}); readonly nativeRules = nativeRuleIds;
  readonly rules = ruleExclusion; readonly currentPage = signal(1); readonly total = signal(0); readonly containerName = signal(''); readonly entryPage = signal(1);
  readonly hub = new LocalTable<HubItem>(item => `${item.type} ${item.name} ${item.status}`); readonly hubStatus = signal<HubStatus | null>(null);
  readonly hubUpgradable = computed(() => this.hub.items().filter(item => item.status === 'upgradable').length);
  readonly expanded = signal<ReadonlySet<number>>(new Set()); readonly tried = signal(false);
  readonly durationPresets = durationPresets; readonly statusLabels = hubStatusLabels; readonly errorFor = fieldError;
  readonly filters = new FormGroup({ value: text(), type: text(), origin: text(), scenario: text(), ip: text(), from: text(), to: text() });
  readonly filterSchema = z.unknown().transform((value): unknown => {
    const f = value as ReturnType<typeof this.filters.getRawValue>;
    return this.page === 'decisions' ? { ...(f.value ? { value: f.value } : {}), ...(f.type ? { type: f.type } : {}), ...(f.origin ? { origin: f.origin } : {}) } :
      { ...(f.scenario ? { scenario: f.scenario } : {}), ...(f.ip ? { ip: f.ip } : {}), ...(f.from ? { from: utc(f.from) } : {}), ...(f.to ? { to: utc(f.to) } : {}) };
  }).pipe(this.page === 'decisions' ? DecisionQuerySchema : AlertQuerySchema);
  private readonly appliedFilters = signal<Record<string, string | number>>({});
  readonly filtered = computed(() => Object.keys(this.appliedFilters()).length > 0);
  readonly decisionForm = new FormGroup({ value: text(), type: text('ban'), duration: text('4h'), reason: text() }, { validators: zodValidator(DecisionCreateSchema) });
  readonly entryForm = new FormGroup({ value: text(), expiresAt: text(), note: text() });
  readonly entrySchema = z.unknown().transform(value => { const f = value as ReturnType<typeof this.entryForm.getRawValue>; return { ...f, expiresAt: f.expiresAt ? utc(f.expiresAt) : null }; }).pipe(AllowlistEntryInputSchema);
  readonly canCloseDecision = () => this.discard(this.decisionForm);
  readonly canCloseEntry = () => this.discard(this.entryForm);
  constructor() {
    [this.filters, this.decisionForm, this.entryForm].forEach(form => watchForm(form));
    this.filters.setValidators(zodValidator(this.filterSchema)); this.filters.updateValueAndValidity();
    this.entryForm.setValidators(zodValidator(this.entrySchema)); this.entryForm.updateValueAndValidity();
    const ip = this.page === 'alerts' ? this.route.snapshot.queryParamMap?.get('ip') : null;
    if (ip) { this.filters.controls.ip.setValue(ip); void this.filter(); } else void this.load();
    if (this.page === 'alerts') void this.loadHosts();
  }
  load(page = this.currentPage()): Promise<void> { return this.loading.run(async () => {
    if (this.page === 'decisions' || this.page === 'alerts') {
      const query = new URLSearchParams(Object.entries({ ...this.appliedFilters(), page, perPage: 50 }).map(([key, value]) => [key, String(value)]));
      if (this.page === 'decisions') { const result = await this.api.get(`/security/decisions?${query}`, DecisionPageSchema); this.decisions.set(result.items); this.total.set(result.total); this.currentPage.set(result.page); }
      else { const result = await this.api.get(`/security/alerts?${query}`, AlertPageSchema); this.alerts.set(result.items); this.alertsTruncated.set(result.truncated); this.total.set(result.total); this.currentPage.set(result.page); }
    }
    if (this.page === 'allowlists') {
      this.allowlists.set(await this.api.get('/security/allowlists', AllowlistsSchema));
      if (!this.allowlists().some(item => item.name === this.containerName())) this.containerName.set(this.allowlists()[0]?.name ?? '');
      this.entryPage.set(Math.max(1, Math.min(this.entryPage(), Math.ceil((this.container()?.entries.length ?? 0) / 50))));
    }
    if (this.page === 'hub') { const status = await this.api.get('/security/hub', HubStatusSchema); this.hubStatus.set(status); this.hub.replace(status.items); }
  }); }
  filter(): Promise<void> {
    this.filters.markAllAsTouched(); if (this.filters.invalid) return Promise.resolve();
    this.appliedFilters.set(Object.fromEntries(Object.entries(this.filterSchema.parse(this.filters.getRawValue())).filter((entry): entry is [string, string | number] => entry[1] !== undefined))); return this.load(1);
  }
  clearFilters(): Promise<void> { this.filters.reset(); return this.filter(); }
  private async loadHosts(): Promise<void> {
    try { this.hosts.set((await fetchAll(this.api, '/proxy-hosts', ProxyHostSchema)).filter(host => this.permissions.canEdit(host))); this.hostError.set(''); }
    catch { this.hostError.set('Host choices could not be loaded. Refresh hosts to retry.'); }
  }
  refreshHosts(): Promise<void> { return this.loadHosts(); }
  container(): Allowlist | undefined { return this.allowlists().find(item => item.name === this.containerName()); }
  chooseContainer(name: string): void { this.containerName.set(name); this.entryPage.set(1); }
  entries() { return this.container()?.entries.slice((this.entryPage() - 1) * 50, this.entryPage() * 50) ?? []; }
  private async discard(form: FormGroup): Promise<boolean> {
    if (this.state.busy()) return false;
    if (!form.dirty) return true;
    return this.confirm.ask({ title: 'Discard changes?', message: 'This entry is not saved yet.', confirmLabel: 'Discard changes' });
  }
  private openEditor(form: FormGroup): void {
    form.reset(); this.tried.set(false); this.state.error.set(''); this.editor()?.show();
  }
  openDecision(): void { if (this.permissions.admin()) this.openEditor(this.decisionForm); }
  openEntry(): void { if (this.permissions.admin() && this.container()) this.openEditor(this.entryForm); }
  setDuration(value: string): void { this.decisionForm.controls.duration.setValue(value); this.decisionForm.markAsDirty(); }
  createDecision(): Promise<void> {
    if (!this.permissions.admin()) return Promise.resolve();
    this.tried.set(true);
    return this.state.run(async () => {
      await this.api.post('/security/decisions', DecisionSchema, DecisionCreateSchema.parse(this.decisionForm.getRawValue()));
      this.notice.set('Added to the blocklist.'); this.decisionForm.reset(); this.editor()?.close(); await this.load(1);
    }, this.decisionForm);
  }
  async unbanAddress(item: Decision): Promise<void> {
    if (!this.permissions.admin() || !await this.confirm.ask({ title: 'Unban address', message: message('Unban {address}? Every ban on this address is removed.', { address: item.value }), confirmLabel: 'Unban address' })) return;
    await this.state.run(async () => { await this.api.post('/security/decisions/unban', NoContentSchema, DecisionUnbanSchema.parse({ value: item.value })); this.notice.set('Address unbanned.'); await this.load(); });
  }
  addEntry(): Promise<void> {
    if (!this.permissions.admin() || !this.container()) return Promise.resolve();
    this.tried.set(true);
    return this.state.run(async () => {
      await this.api.post(`/security/allowlists/${encodeURIComponent(this.containerName())}/entries`, AllowlistEntrySchema, this.entrySchema.parse(this.entryForm.getRawValue()));
      this.notice.set('Allowlist entry added.'); this.entryForm.reset(); this.editor()?.close(); await this.load();
    }, this.entryForm);
  }
  async removeEntry(value: string): Promise<void> {
    if (!this.permissions.admin() || !this.container() || !await this.confirm.ask({ title: 'Remove allowlist entry', message: message('Remove {address} from {name}?', { address: value, name: this.containerName() }), confirmLabel: 'Remove entry' })) return;
    await this.state.run(async () => { await this.api.delete(`/security/allowlists/${encodeURIComponent(this.containerName())}/entries/${encodeURIComponent(value)}`); this.notice.set('Allowlist entry deleted.'); await this.load(); });
  }
  hubOperation(operation: 'update' | 'upgrade'): Promise<void> {
    if (!this.permissions.admin()) return Promise.resolve();
    return this.state.run(async () => { this.hubResult.set(await this.api.post(`/security/hub/${operation}`, HubOperationResultSchema, undefined, { timeoutMs: 130_000 })); await this.load(); });
  }
  isExpanded(alert: Alert): boolean { return this.expanded().has(alert.id); }
  toggleAlert(alert: Alert): void {
    this.expanded.update(items => { const next = new Set(items); if (!next.delete(alert.id)) next.add(alert.id); return next; });
  }
  hostFor(alert: Alert): number | null {
    const selected = this.selectedHosts()[alert.id];
    const id = selected === undefined ? alert.hostId : selected;
    return this.hosts().some(host => host.id === id && this.permissions.canEdit(host)) ? id : null;
  }
  selectHost(alert: Alert, value: string): void { this.selectedHosts.update(items => ({ ...items, [alert.id]: value ? Number(value) : null })); }
  exclusionKey(alert: Alert, rule: string): string { return `${alert.id}:${this.hostFor(alert)}:${rule}`; }
  targetScope(alert: Alert): string {
    const chosen = this.targetScopes()[alert.id], rules = nativeRuleIds(alert.appsec?.matchedRules ?? []);
    if (chosen !== undefined && (chosen === '' || rules.includes(chosen))) return chosen;
    return rules.length === 1 ? rules[0] ?? '' : '';
  }
  selectTargetScope(alert: Alert, value: string): void { this.targetScopes.update(items => ({ ...items, [alert.id]: value })); }
  targetKey(alert: Alert): string { return `${alert.id}:${this.hostFor(alert)}:target:${this.targetScope(alert) || '*'}:${alert.matchedTarget ?? ''}`; }
  excludeTarget(alert: Alert): Promise<void> {
    const hostId = this.hostFor(alert), body = targetExclusion(alert.matchedTarget, this.targetScope(alert) || null), key = this.targetKey(alert);
    if (!body || !this.permissions.writable() || !this.hosts().some(host => host.id === hostId && this.permissions.canEdit(host)) || this.excluded().includes(key)) return Promise.resolve();
    return this.exclusion.run(async () => {
      const result = await this.api.post(`/proxy-hosts/${hostId}/waf-exclusions`, WafExclusionMutationResponseSchema, body);
      this.exclusion.report(result.apply); this.excluded.update(items => [...items, key]);
    });
  }
  excludeRule(alert: Alert, rule: string): Promise<void> {
    const hostId = this.hostFor(alert), body = ruleExclusion(rule);
    const key = this.exclusionKey(alert, rule);
    if (!body || !this.hosts().some(host => host.id === hostId && this.permissions.canEdit(host)) || this.excluded().includes(key)) return Promise.resolve();
    return this.exclusion.run(async () => {
      const result = await this.api.post(`/proxy-hosts/${hostId}/waf-exclusions`, WafExclusionMutationResponseSchema, body);
      this.exclusion.report(result.apply); this.excluded.update(items => [...items, key]);
    });
  }
}
