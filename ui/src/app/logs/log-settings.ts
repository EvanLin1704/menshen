import { I18nService, TranslatePipe } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, output, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { RouterLink } from '@angular/router';
import { LogsSettingsSchema, SettingsMutationResponseSchema, SettingsPatchSchema, SettingsSchema } from '@npc/shared';
import type { LogsSettings } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fieldError, zodValidator } from '../core/forms/zod-validator';
import { watchForm } from '../hosts/form-errors';
import { ResourceState } from '../hosts/resource-state';
import { changedFields } from '../updates/presentation';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { ButtonComponent } from '../ui/button/button';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';

@Component({
  selector: 'app-log-settings', standalone: true,
  imports: [TranslatePipe, ReactiveFormsModule, RouterLink, ApplyResultComponent, ButtonComponent, DialogComponent, IconComponent],
  templateUrl: './log-settings.html', changeDetection: ChangeDetectionStrategy.OnPush,
  styles: `.size { font-variant-numeric: tabular-nums; }
    .form-grid { gap: var(--space-3) var(--space-4); }
    .rules { margin: 0; padding-left: var(--space-5); display: grid; gap: var(--space-1); color: var(--color-muted); font-size: var(--font-size-small); }`,
})
export class LogSettingsComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient);
  readonly saved = output<LogsSettings>();
  readonly dialog = viewChild.required<DialogComponent>('dialog');
  readonly loading = new ActionState(); readonly state = new ResourceState();
  readonly baseline = signal<LogsSettings | null>(null);
  readonly errorFor = fieldError;
  readonly form = new FormGroup({
    enabled: new FormControl(true, { nonNullable: true }),
    retentionDays: new FormControl<number | null>(7), maxTotalMiB: new FormControl<number | null>(1024),
  }, { validators: zodValidator(LogsSettingsSchema) });
  constructor() { watchForm(this.form); }

  open(): Promise<void> {
    this.state.error.set(''); this.state.apply.set(null); this.dialog().show();
    return this.loading.run(async () => { this.populate((await this.api.get('/settings', SettingsSchema)).logs); });
  }
  close(): void { this.dialog().close(); }
  private populate(settings: LogsSettings): void { this.baseline.set(settings); this.form.reset(settings); }
  hasChanges(): boolean { const baseline = this.baseline(); return !!baseline && Object.keys(changedFields(baseline, this.form.getRawValue())).length > 0; }
  gib(): string {
    const value = this.form.controls.maxTotalMiB.value;
    return typeof value === 'number' && Number.isFinite(value) ? this.i18n.number(value / 1024, { maximumFractionDigits: 2 }) : '—';
  }
  save(): Promise<void> {
    const baseline = this.baseline();
    if (!baseline || !this.hasChanges()) return Promise.resolve();
    return this.state.run(async () => {
      const body = SettingsPatchSchema.parse({ logs: changedFields(baseline, this.form.getRawValue()) }, { jitless: true });
      const result = await this.api.patch('/settings', SettingsMutationResponseSchema, body);
      this.populate(result.item.logs); this.state.report(result.apply); this.saved.emit(result.item.logs);
      if (result.apply.status !== 'failed' && result.apply.status !== 'rolled_back') this.close();
    }, this.form);
  }
}
