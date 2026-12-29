import { I18nService, TranslatePipe, message, LocaleDatePipe } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, effect, inject, input, signal, untracked } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { AppsecRulesSchema, DeleteMutationResponseSchema, WafExclusionInputSchema, WafExclusionMutationResponseSchema, WafExclusionsSchema, z } from '@npc/shared';
import type { AppsecRule, WafExclusion } from '@npc/shared';
import type { TranslationKey } from '../core/i18n/i18n';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, zodValidator } from '../core/forms/zod-validator';
import { watchForm } from '../hosts/form-errors';
import { ResourceState } from '../hosts/resource-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { DataTableComponent } from '../ui/data-table/data-table';
import { IconComponent } from '../ui/icon/icon';
import { ConfirmService } from '../ui/confirm/confirm';

type ExclusionFormValue = { kind: string; value: string; note: string; collection: string; name: string; ruleId: string };
export function exclusionBody(value: ExclusionFormValue): unknown {
  return value.kind === 'target' ? { kind: 'target', ruleId: value.ruleId.trim() || null, target: `${value.collection}:${value.name.trim()}`, note: value.note } :
    { kind: value.kind, value: value.value, note: value.note };
}
export const targetCollections: readonly (readonly [string, TranslationKey])[] = [
  ['ARGS', 'Parameter value (ARGS)'], ['ARGS_NAMES', 'Parameter name (ARGS_NAMES)'], ['REQUEST_COOKIES', 'Cookie value (REQUEST_COOKIES)'],
  ['REQUEST_COOKIES_NAMES', 'Cookie name (REQUEST_COOKIES_NAMES)'], ['REQUEST_HEADERS', 'Request header (REQUEST_HEADERS)'],
];
export const exclusionKindLabels: Readonly<Record<WafExclusion['kind'], TranslationKey>> = { rule_id: 'Rule ID', rule_name: 'Rule name', path: 'Path prefix', target: 'Parameter' };

@Component({
  selector: 'app-waf-exclusions', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ReactiveFormsModule, ApplyResultComponent, BadgeComponent, ButtonComponent, DataTableComponent, IconComponent],
  template: `<div class="exclusions">
  <div class="intro"><p class="muted">{{ 'Each exclusion skips a rule (by ID or name), a path prefix, or one parameter for this host only.' | t: i18n.language() }}</p><button appButton type="button" variant="ghost" size="sm" iconOnly [disabled]="loading.busy()" [attr.aria-label]="'Refresh exclusions' | t: i18n.language()" [title]="'Refresh exclusions' | t: i18n.language()" (click)="load()"><app-icon name="rotate-cw" /></button></div>
  @if (editable()) { <form class="add" [class.target]="form.controls.kind.value === 'target'" [formGroup]="form" (ngSubmit)="add()" novalidate [attr.aria-label]="'Add exclusion' | t: i18n.language()">
    <div class="field kind"><label for="exclusion-kind">{{ 'Kind' | t: i18n.language() }}</label><select id="exclusion-kind" formControlName="kind" (change)="kindChanged()"><option value="rule_id">{{ 'Rule ID' | t: i18n.language() }}</option><option value="rule_name">{{ 'Rule name' | t: i18n.language() }}</option><option value="path">{{ 'Path prefix' | t: i18n.language() }}</option><option value="target">{{ 'Parameter' | t: i18n.language() }}</option></select></div>
    @if (form.controls.kind.value === 'target') {
      <div class="field collection"><label for="exclusion-collection">{{ 'Where' | t: i18n.language() }}</label><select id="exclusion-collection" formControlName="collection">@for (item of collections; track item[0]) { <option [value]="item[0]">{{ (item[1]) | t: i18n.language() }}</option> }</select></div>
      <div class="field name"><label for="exclusion-target">{{ 'Name' | t: i18n.language() }}</label><input id="exclusion-target" formControlName="name" class="mono" spellcheck="false" autocomplete="off" maxlength="128" [placeholder]="'comment' | t: i18n.language()"><p class="error">{{ (tried() ? targetError() : '') | t: i18n.language() }}</p></div>
      <div class="field rule"><label for="exclusion-rule">{{ 'Rule ID' | t: i18n.language() }}<span class="optional">{{ 'optional' | t: i18n.language() }}</span></label><input id="exclusion-rule" formControlName="ruleId" spellcheck="false" autocomplete="off" inputmode="numeric" maxlength="7" [placeholder]="'All CRS rules' | t: i18n.language()"><p class="error">{{ (tried() ? errorFor(form, 'ruleId') : '') | t: i18n.language() }}</p></div>
      <p class="hint target-hint">{{ 'The OWASP CRS rules stop inspecting this parameter on this host; virtual patches for known CVEs still check it. Leave the rule ID empty to skip it for all CRS rules, or enter one rule ID (from an alert) to skip it for that rule only.' | t: i18n.language() }}</p>
    } @else if (form.controls.kind.value === 'rule_name') {
      <div class="field value"><label for="exclusion-value">{{ 'Rule' | t: i18n.language() }}</label><div class="input-group"><input #search id="rule-search" type="search" class="search" [placeholder]="'Search rules' | t: i18n.language()" [attr.aria-label]="'Search rules' | t: i18n.language()" (input)="query.set(search.value)"><select id="exclusion-value" formControlName="value"><option value="">{{ (ruleLoading.busy() ? 'Loading rules…' : choices().length ? 'Choose rule' : 'No rules match') | t: i18n.language() }}</option>@for (rule of choices(); track rule.name) { <option [value]="rule.name">{{ rule.name }} — {{ rule.description }}</option> }</select></div><p class="error">{{ (tried() ? errorFor(form, 'value') : '') | t: i18n.language() }}</p></div>
    } @else {
      <div class="field value"><label for="exclusion-value">{{ (form.controls.kind.value === 'path' ? 'Path prefix' : 'Rule ID') | t: i18n.language() }}</label><input id="exclusion-value" formControlName="value" class="mono" spellcheck="false" autocomplete="off" [placeholder]="(form.controls.kind.value === 'path' ? '/api/upload' : '942100') | t: i18n.language()"><p class="error">{{ (tried() ? errorFor(form, 'value') : '') | t: i18n.language() }}</p></div>
    }
    <div class="field note"><label for="exclusion-note">{{ 'Note' | t: i18n.language() }}<span class="optional">{{ 'optional' | t: i18n.language() }}</span></label><input id="exclusion-note" formControlName="note" maxlength="200" autocomplete="off" [placeholder]="'Why this is a false positive' | t: i18n.language()"><p class="error">{{ (tried() ? errorFor(form, 'note') : '') | t: i18n.language() }}</p></div>
    <div class="submit"><button appButton type="submit" variant="primary" [disabled]="state.busy()"><app-icon name="plus" />{{ 'Add exclusion' | t: i18n.language() }}</button></div>
  </form> }
  @if (ruleLoading.error() && editable()) { <div class="callout warning" role="alert"><app-icon name="triangle-alert" /><div>{{ (ruleLoading.error()) | t: i18n.language() }} <button appButton type="button" size="sm" (click)="loadRules()">{{ 'Retry rules' | t: i18n.language() }}</button></div></div> }
  @if (loading.error()) { <div class="callout danger" role="alert"><app-icon name="circle-alert" /><div>{{ (loading.error()) | t: i18n.language() }}</div></div> }
  <app-data-table [caption]="'WAF exclusions' | t: i18n.language()" [empty]="!items().length" [columns]="editable() ? 5 : 4" emptyIcon="shield" [emptyMessage]="(loading.busy() ? 'Loading exclusions…' : 'No WAF exclusions.') | t: i18n.language()" [emptyHint]="(loading.busy() ? '' : 'Add one when a WAF rule blocks legitimate requests on this host.') | t: i18n.language()">
    <ng-container table-header><tr><th scope="col">{{ 'Kind' | t: i18n.language() }}</th><th scope="col">{{ 'Value' | t: i18n.language() }}</th><th scope="col">{{ 'Note' | t: i18n.language() }}</th><th scope="col">{{ 'Created' | t: i18n.language() }}</th>@if (editable()) { <th scope="col" class="actions"><span class="sr-only">{{ 'Actions' | t: i18n.language() }}</span></th> }</tr></ng-container>
    <ng-container table-rows>@for (item of items(); track item.id) {
      <tr>
        <td><app-badge [tone]="item.kind === 'path' ? 'neutral' : item.kind === 'target' ? 'warning' : 'info'">{{ (kindLabels[item.kind]) | t: i18n.language() }}</app-badge></td>
        @if (item.kind === 'target') { <td class="target"><code class="mono">{{ item.target }}</code><small>{{ (item.ruleId ? 'Rule {id} only' : 'All CRS rules') | t: i18n.language(): {id: item.ruleId ?? ''} }}</small></td> }
        @else { <td><code class="mono">{{ item.value }}</code></td> }
        <td>@if (item.note) { {{ item.note }} } @else { <span class="faint">—</span> }</td>
        <td class="nowrap muted">{{ item.createdAt | localDate: i18n.language() }}</td>
        @if (editable()) { <td class="actions"><button appButton type="button" variant="danger-ghost" size="sm" iconOnly [disabled]="state.busy()" [attr.aria-label]="'Delete exclusion {name}' | t: i18n.language(): {name: displayValue(item)}" [title]="'Delete exclusion' | t: i18n.language()" (click)="remove(item)"><app-icon name="trash-2" /></button></td> }
      </tr>
    }</ng-container>
  </app-data-table>
  @if (state.error()) { <div class="callout danger" role="alert"><app-icon name="circle-alert" /><div>{{ (state.error()) | t: i18n.language() }}</div></div> }
  <app-apply-result [result]="state.apply()" />
</div>`,
  styles: `:host { display: block; padding-top: var(--space-3); container-type: inline-size; }
    .exclusions { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-3); }
    .intro { display: flex; align-items: flex-start; justify-content: space-between; gap: var(--space-3); }
    .intro p { font-size: var(--font-size-small); padding-top: 4px; }
    .add { display: grid; grid-template-columns: 140px minmax(0, 1fr) minmax(0, 0.8fr) auto; gap: var(--space-2) var(--space-3); align-items: start; padding: var(--space-3); border: var(--border); border-radius: var(--radius-sm); background: var(--color-subtle); }
    .add:has(.input-group) { grid-template-columns: 140px minmax(0, 1fr) auto; }
    .add:has(.input-group) .value { grid-column: 2 / 4; }
    .add:has(.input-group) .note { grid-column: 1 / 3; }
    .field { gap: 4px; }
    .field > label { font-size: var(--font-size-small); color: var(--color-muted); }
    .input-group > .search { flex: 0 0 34%; }
    .submit { padding-top: 21px; }
    .add:has(.input-group) .submit { grid-column: 3; grid-row: 2; }
    /* Parameter: kind | where | name on the first row, rule ID | note | add on the second. */
    .add.target { grid-template-columns: 140px minmax(0, 1fr) minmax(0, 1fr) auto; }
    .add.target .name { grid-column: 3 / 5; }
    .add.target .rule { grid-column: 1; }
    .add.target .note { grid-column: 2 / 4; }
    .add.target .target-hint { grid-column: 1 / -1; grid-row: 3; }
    td.target code, td.target small { display: block; }
    td.target small { color: var(--color-muted); font-size: var(--font-size-small); }
    app-apply-result:empty { display: none; }
    td { overflow-wrap: break-word; }
    th, td { position: relative; }
    /* Sized by the modal body, not the page: the editor is a full-width sheet on phones. */
    @container (max-width: 560px) { .add, .add:has(.input-group) { grid-template-columns: minmax(0, 1fr); } .add .note, .add:has(.input-group) .value, .add:has(.input-group) .note, .add:has(.input-group) .submit, .add.target .name, .add.target .rule, .add.target .note, .add.target .target-hint { grid-column: auto; grid-row: auto; } .add.target { grid-template-columns: minmax(0, 1fr); } .submit { padding-top: 0; } .input-group { flex-wrap: wrap; } .input-group > .search { flex: 1 1 100%; } }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class WafExclusionsComponent {
  readonly i18n = inject(I18nService);
  readonly hostId = input.required<number>(); readonly editable = input(false);
  private readonly api = inject(ApiClient); private readonly confirm = inject(ConfirmService); readonly state = new ResourceState(); readonly loading = new ActionState(); readonly ruleLoading = new ActionState();
  readonly items = signal<WafExclusion[]>([]); readonly rules = signal<AppsecRule[]>([]); readonly query = signal(''); readonly tried = signal(false);
  readonly errorFor = fieldError; readonly collections = targetCollections; readonly kindLabels = exclusionKindLabels;
  readonly form = new FormGroup({
    kind: new FormControl('rule_id', { nonNullable: true }), value: new FormControl('', { nonNullable: true }), note: new FormControl('', { nonNullable: true }),
    collection: new FormControl('ARGS', { nonNullable: true }), name: new FormControl('', { nonNullable: true }), ruleId: new FormControl('', { nonNullable: true }),
  });
  readonly schema = z.unknown().transform(value => exclusionBody(value as ExclusionFormValue)).pipe(WafExclusionInputSchema);
  constructor() {
    watchForm(this.form); this.form.setValidators(zodValidator(this.schema)); this.form.updateValueAndValidity();
    effect(() => { this.hostId(); const editable = this.editable(); untracked(() => { void this.load(); if (editable) void this.loadRules(); }); });
  }
  displayValue(item: WafExclusion): string { return item.kind === 'target' ? `${item.target} (${item.ruleId ?? this.i18n.t('All CRS rules')})` : item.value; }
  targetError(): string {
    const issues = this.form.errors?.['zod'] as { path: PropertyKey[] }[] | undefined;
    return issues?.some(issue => issue.path[0] === 'target') ? 'Use 1–128 letters, digits, dots, dashes or underscores; no spaces or wildcards.' : '';
  }
  choices(): AppsecRule[] { const query = this.query().toLowerCase(); return this.rules().filter(rule => rule.name === this.form.controls.value.value || `${rule.name} ${rule.description} ${rule.tags.join(' ')}`.toLowerCase().includes(query)); }
  kindChanged(): void { this.form.patchValue({ value: '', name: '', ruleId: '' }); this.query.set(''); this.tried.set(false); }
  load(): Promise<void> { return this.loading.run(async () => this.items.set(await this.api.get(`/proxy-hosts/${this.hostId()}/waf-exclusions`, WafExclusionsSchema))); }
  loadRules(): Promise<void> { return this.ruleLoading.run(async () => this.rules.set(await this.api.get('/security/appsec-rules', AppsecRulesSchema))); }
  add(): Promise<void> {
    if (!this.editable()) return Promise.resolve();
    this.tried.set(true);
    return this.state.run(async () => {
      const result = await this.api.post(`/proxy-hosts/${this.hostId()}/waf-exclusions`, WafExclusionMutationResponseSchema, this.schema.parse(this.form.getRawValue()));
      this.state.report(result.apply); this.items.update(items => [...items, result.item]); this.form.reset({ kind: this.form.controls.kind.value, collection: this.form.controls.collection.value }); this.query.set(''); this.tried.set(false);
    }, this.form);
  }
  async remove(item: WafExclusion): Promise<void> {
    if (!this.editable() || item.proxyHostId !== this.hostId() || !await this.confirm.ask({ title: 'Delete WAF exclusion', message: message('Delete exclusion {name}?', { name: this.displayValue(item) }), confirmLabel: 'Delete exclusion' })) return;
    await this.state.run(async () => {
      const result = await this.api.delete(`/proxy-hosts/${this.hostId()}/waf-exclusions/${item.id}`, DeleteMutationResponseSchema);
      this.state.report(result.apply); this.items.update(items => items.filter(row => row.id !== item.id));
    });
  }
}
