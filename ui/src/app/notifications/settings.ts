import { MessageCatalog } from '../core/i18n/catalog';
import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { NotificationsSettingsSchema, SettingsMutationResponseSchema, SettingsPatchSchema, SettingsSchema, SeveritySchema } from '@npc/shared';
import type { NotificationsSettings, Severity } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { zodValidator } from '../core/forms/zod-validator';
import { watchForm } from '../hosts/form-errors';
import { ResourcePermissions, ResourceState } from '../hosts/resource-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { ButtonComponent } from '../ui/button/button';
import { IconComponent } from '../ui/icon/icon';
import { changedFields } from '../updates/presentation';
import { SectionHeaderComponent } from '../updates/section-header';
import { thresholdHints } from './labels';
import { notificationPages } from './notifications.routes';

@Component({
  selector: 'app-notification-settings', standalone: true, imports: [TranslatePipe, ReactiveFormsModule, ApplyResultComponent, ButtonComponent, IconComponent, SectionHeaderComponent],
  templateUrl: './settings.html', styleUrl: '../updates/settings-page.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NotificationSettingsComponent {
  readonly i18n = inject(I18nService);
  readonly catalog = inject(MessageCatalog);
  readonly title = message('Notifications'); readonly pagesLabel = message('Notifications pages'); readonly pages = notificationPages;
  readonly description = message('Defaults for new channels and the built-in notifications npc sends.');
  private readonly api = inject(ApiClient); readonly permissions = new ResourcePermissions(); readonly severities = SeveritySchema.options; readonly thresholdHints = thresholdHints;
  readonly loading = new ActionState(); readonly state = new ResourceState(); readonly baseline = signal<NotificationsSettings | null>(null);
  readonly form = new FormGroup({ defaultThreshold: new FormControl<Severity>('high', { nonNullable: true }), wafDigest: new FormControl(true, { nonNullable: true }), loginAnomalies: new FormControl(true, { nonNullable: true }) });
  constructor() { watchForm(this.form); this.form.setValidators(zodValidator(NotificationsSettingsSchema)); void this.load(); }
  private populate(settings: NotificationsSettings): void { this.baseline.set(settings); this.form.reset(settings); if (!this.permissions.admin()) this.form.disable(); }
  hasChanges(): boolean { return Object.keys(changedFields(this.baseline() ?? {}, this.form.getRawValue())).length > 0; }
  discard(): void { const settings = this.baseline(); if (settings && !this.state.busy()) { this.populate(settings); this.state.error.set(''); } }
  load(): Promise<void> { return this.loading.run(async () => { this.populate((await this.api.get('/settings', SettingsSchema)).notifications); }); }
  save(): Promise<void> {
    if (!this.baseline() || !this.permissions.admin() || !this.hasChanges()) return Promise.resolve();
    return this.state.run(async () => {
      const body = SettingsPatchSchema.parse({ notifications: changedFields(this.baseline()!, this.form.getRawValue()) }, { jitless: true });
      const result = await this.api.patch('/settings', SettingsMutationResponseSchema, body); this.populate(result.item.notifications); this.state.report(result.apply);
    }, this.form);
  }
}
