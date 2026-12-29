import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { SettingsMutationResponseSchema, SettingsPatchSchema, SettingsSchema, UpdatesSettingsPatchSchema, z } from '@npc/shared';
import type { UpdatesSettings } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, zodValidator } from '../core/forms/zod-validator';
import { watchForm } from '../hosts/form-errors';
import { ResourcePermissions, ResourceState } from '../hosts/resource-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { IconComponent } from '../ui/icon/icon';
import { changedFields } from './presentation';
import { SectionHeaderComponent } from './section-header';
import { updatesPages } from './updates.routes';

const text = () => new FormControl('', { nonNullable: true });
const check = (value = false) => new FormControl(value, { nonNullable: true });
@Component({
  selector: 'app-update-policy', standalone: true, imports: [TranslatePipe, ReactiveFormsModule, ApplyResultComponent, BadgeComponent, ButtonComponent, IconComponent, SectionHeaderComponent],
  templateUrl: './policy.html', styleUrl: './settings-page.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class UpdatePolicyComponent {
  readonly i18n = inject(I18nService);
  readonly title = message('Updates'); readonly pagesLabel = message('Updates pages'); readonly pages = updatesPages;
  readonly description = message('How often npc checks for updates and which data updates apply by themselves.');
  private readonly api = inject(ApiClient); readonly permissions = new ResourcePermissions();
  readonly loading = new ActionState(); readonly state = new ResourceState(); readonly baseline = signal<UpdatesSettings | null>(null);
  readonly form = new FormGroup({
    checkEveryHours: new FormControl<number | null>(6), hubHour: new FormControl<number | null>(4), manifestUrl: text(),
    autoApply: new FormGroup({ hubRules: check(true), geoip: check(true), cloudflare: check(true), ipsRules: check(true) }),
    githubTokenValue: text(), nvdApiKeyValue: text(), clearGithub: check(), clearNvd: check(),
  });
  readonly fields = this.form.controls; readonly errorFor = fieldError;
  readonly schema = z.unknown().transform(() => this.values()).pipe(UpdatesSettingsPatchSchema);
  constructor() { watchForm(this.form); this.form.setValidators(zodValidator(this.schema)); void this.load(); }
  private values(): Record<string, unknown> {
    const value = this.form.getRawValue();
    return { checkEveryHours: value.checkEveryHours, hubHour: value.hubHour, manifestUrl: value.manifestUrl || null, autoApply: value.autoApply,
      ...(value.clearGithub ? { githubTokenValue: null } : value.githubTokenValue ? { githubTokenValue: value.githubTokenValue } : {}),
      ...(value.clearNvd ? { nvdApiKeyValue: null } : value.nvdApiKeyValue ? { nvdApiKeyValue: value.nvdApiKeyValue } : {}),
    };
  }
  changes(): Record<string, unknown> { return changedFields(this.baseline() ?? {}, this.values()); }
  hasChanges(): boolean { return Object.keys(this.changes()).length > 0; }
  private populate(settings: UpdatesSettings): void {
    this.baseline.set(settings);
    this.form.reset({ ...settings, manifestUrl: settings.manifestUrl ?? '', githubTokenValue: '', nvdApiKeyValue: '', clearGithub: false, clearNvd: false });
    if (!this.permissions.admin()) this.form.disable();
  }
  discard(): void { const settings = this.baseline(); if (settings && !this.state.busy()) { this.populate(settings); this.state.error.set(''); } }
  load(): Promise<void> { return this.loading.run(async () => { this.populate((await this.api.get('/settings', SettingsSchema)).updates); }); }
  save(): Promise<void> {
    if (!this.baseline() || !this.permissions.admin() || !this.hasChanges()) return Promise.resolve();
    return this.state.run(async () => {
      const body = SettingsPatchSchema.parse({ updates: this.changes() }, { jitless: true });
      try { const result = await this.api.patch('/settings', SettingsMutationResponseSchema, body); this.populate(result.item.updates); this.state.report(result.apply); }
      finally { this.fields.githubTokenValue.reset(); this.fields.nvdApiKeyValue.reset(); }
    }, this.form);
  }
}
