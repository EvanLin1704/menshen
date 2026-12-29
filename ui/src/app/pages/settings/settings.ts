import { I18nService, LocaleDatePipe, TranslatePipe, message } from '../../core/i18n/i18n';
import type { TranslationKey } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { SettingsMutationResponseSchema, SettingsPatchSchema, SettingsSchema, languageNames, languageTags, languages, z } from '@npc/shared';
import type { ApplyResult, Language, Settings } from '@npc/shared';
import { ApiClient } from '../../core/api/api-client';
import { ActionState } from '../../core/forms/action-state';
import { fieldError, punycodeUrl, zodValidator } from '../../core/forms/zod-validator';
import { watchForm } from '../../hosts/form-errors';
import { ApplyResultComponent } from '../../ui/apply-result/apply-result';
import { ButtonComponent } from '../../ui/button/button';
import { CardComponent } from '../../ui/card/card';
import { IconComponent } from '../../ui/icon/icon';
import { PageHeaderComponent } from '../../ui/page-header/page-header';
import { ToastService } from '../../ui/toast/toast.service';

export const settingsFormSchema = z.object({
  general: SettingsSchema.shape.general,
  nginx: z.object({ defaultSite: z.object({ mode: z.string(), redirectUrl: z.string() }), publicHttpsPort: z.number().nullable() }),
  acme: z.object({ email: z.string(), directoryUrl: z.string(), caBundlePath: z.string(), profile: z.string(), keyType: z.string(), tosAcceptedAt: z.boolean() }),
}).transform((value): unknown => ({
  general: value.general,
  nginx: { defaultSite: value.nginx.defaultSite.mode === 'redirect' ? value.nginx.defaultSite : { mode: value.nginx.defaultSite.mode }, publicHttpsPort: value.nginx.publicHttpsPort },
  acme: { email: value.acme.email || null, directoryUrl: value.acme.directoryUrl, caBundlePath: value.acme.caBundlePath || null, profile: value.acme.profile || null, keyType: value.acme.keyType, tosAcceptedAt: value.acme.tosAcceptedAt ? new Date().toISOString() : null },
})).pipe(SettingsPatchSchema);

const defaultSiteModes: readonly { readonly value: string; readonly label: TranslationKey; readonly hint: TranslationKey }[] = [
  { value: 'close_444', label: 'Close connection (444)', hint: 'Drop the connection without an answer. Scanners learn nothing.' },
  { value: 'not_found', label: 'Not found (404)', hint: 'Answer with a plain 404 page.' },
  { value: 'landing', label: 'Landing page', hint: 'Show a simple page saying that no host is set up for this address.' },
  { value: 'redirect', label: 'Redirect (301)', hint: 'Send visitors to another address.' },
];
const directories = {
  production: 'https://acme-v02.api.letsencrypt.org/directory',
  staging: 'https://acme-staging-v02.api.letsencrypt.org/directory',
} as const;
type DirectoryChoice = keyof typeof directories | 'custom';

@Component({
  selector: 'app-settings', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ReactiveFormsModule, ApplyResultComponent, ButtonComponent, CardComponent, IconComponent, PageHeaderComponent],
  templateUrl: './settings.html', styleUrl: './settings.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SettingsComponent {
  readonly i18n = inject(I18nService);
  readonly heading = { title: 'Settings', description: 'Instance-wide defaults: language, what nginx does with unknown domains, and Let’s Encrypt.' } as const satisfies Record<string, TranslationKey>;
  readonly languages = languages; readonly languageNames = languageNames; readonly languageTags = languageTags; readonly defaultSiteModes = defaultSiteModes;
  private readonly api = inject(ApiClient); private readonly toasts = inject(ToastService);
  readonly state = new ActionState(); readonly loading = new ActionState(); readonly loaded = signal(false);
  readonly apply = signal<ApplyResult | null>(null); readonly errorFor = fieldError;
  readonly customDirectory = signal(false);
  private acceptedAt: string | null = null;
  private current: Settings | null = null;
  readonly form = new FormGroup({
    general: new FormGroup({ language: new FormControl<Language>('zh-TW', { nonNullable: true }) }),
    nginx: new FormGroup({ defaultSite: new FormGroup({ mode: new FormControl('close_444', { nonNullable: true }), redirectUrl: new FormControl('', { nonNullable: true }) }), publicHttpsPort: new FormControl<number | null>(443) }),
    acme: new FormGroup({
      email: new FormControl('', { nonNullable: true }), directoryUrl: new FormControl('', { nonNullable: true }),
      caBundlePath: new FormControl('', { nonNullable: true }), profile: new FormControl('', { nonNullable: true }),
      keyType: new FormControl('ec256', { nonNullable: true }), tosAcceptedAt: new FormControl(false, { nonNullable: true }),
    }),
  }, { validators: zodValidator(settingsFormSchema) });
  constructor() { watchForm(this.form); void this.load(); }
  load(): Promise<void> { return this.loading.run(async () => { this.populate(await this.api.get('/settings', SettingsSchema)); this.loaded.set(true); }); }
  private populate(settings: Settings): void {
    this.current = settings; this.acceptedAt = settings.acme.tosAcceptedAt; this.customDirectory.set(false);
    this.form.reset({ general: settings.general, nginx: { defaultSite: { mode: settings.nginx.defaultSite.mode, redirectUrl: settings.nginx.defaultSite.mode === 'redirect' ? settings.nginx.defaultSite.redirectUrl : '' }, publicHttpsPort: settings.nginx.publicHttpsPort }, acme: { ...settings.acme, email: settings.acme.email ?? '', caBundlePath: settings.acme.caBundlePath ?? '', profile: settings.acme.profile ?? '', tosAcceptedAt: settings.acme.tosAcceptedAt !== null } });
  }
  discard(): void { if (this.current) this.populate(this.current); this.state.error.set(''); }
  acceptedOn(): string | null { return this.form.controls.acme.controls.tosAcceptedAt.value ? this.acceptedAt : null; }
  directory(): DirectoryChoice {
    const url = this.form.controls.acme.controls.directoryUrl.value;
    if (this.customDirectory()) return 'custom';
    return url === directories.production ? 'production' : url === directories.staging ? 'staging' : 'custom';
  }
  chooseDirectory(choice: string): void {
    const control = this.form.controls.acme.controls.directoryUrl;
    if (choice === 'production' || choice === 'staging') { this.customDirectory.set(false); control.setValue(choice === 'production' ? directories.production : directories.staging); }
    else this.customDirectory.set(true);
    control.markAsDirty(); control.markAsTouched();
  }
  normalizeUrls(): void {
    const redirect = this.form.controls.nginx.controls.defaultSite.controls.redirectUrl;
    const directory = this.form.controls.acme.controls.directoryUrl;
    redirect.setValue(punycodeUrl(redirect.value)); directory.setValue(punycodeUrl(directory.value));
  }
  save(): Promise<void> {
    this.normalizeUrls();
    return this.state.run(async () => {
      const patch = settingsFormSchema.parse(this.form.getRawValue());
      if (patch.acme?.tosAcceptedAt && this.acceptedAt) patch.acme.tosAcceptedAt = this.acceptedAt;
      const result = await this.api.patch('/settings', SettingsMutationResponseSchema, patch);
      this.apply.set(result.apply); this.populate(result.item);
      this.i18n.applyServerLanguage(result.item.general.language);
      this.toasts.show(message('Settings saved. nginx: {status}.', { status: message(result.apply.status) }), result.apply.status === 'failed' || result.apply.status === 'rolled_back' ? 'error' : 'success');
    }, this.form);
  }
}
