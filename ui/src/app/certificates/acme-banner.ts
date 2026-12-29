import { I18nService, TranslatePipe } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, input, output, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { SettingsSchema } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { ResourcePermissions } from '../hosts/resource-state';
import { ButtonComponent } from '../ui/button/button';
import { IconComponent } from '../ui/icon/icon';

@Component({
  selector: 'app-acme-banner', standalone: true, imports: [TranslatePipe, RouterLink, ButtonComponent, IconComponent],
  template: `@if (show()) {
    @if (state.error()) { <div class="callout danger" role="alert"><app-icon name="circle-alert" /><div><span>{{ 'ACME prerequisites could not be checked: {value1}' | t: i18n.language(): {value1: ((state.error()) | t: i18n.language())} }}</span><span><button appButton type="button" size="sm" (click)="load()"><app-icon name="rotate-cw" />{{ 'Retry' | t: i18n.language() }}</button></span></div></div> }
    @else if (missing().length) { <div class="callout warning acme" role="status"><app-icon name="triangle-alert" /><div><strong>{{ 'ACME requires {value1}.' | t: i18n.language(): {value1: (missing().map(translateMissing).join(i18n.t(' and ')))} }}</strong><span class="muted">{{ (permissions.admin() ? 'Let’s Encrypt needs them before it can issue certificates. Uploading your own certificate works without them.' : 'Ask an administrator to set them in Settings. Uploading your own certificate works without them.') | t: i18n.language() }}</span></div>@if (permissions.admin()) { <a appButton size="sm" routerLink="/settings"><app-icon name="settings" />{{ 'Configure ACME in Settings' | t: i18n.language() }}</a> }</div> }
  }`,
  styles: `:host { display: contents; } .acme > a { flex: 0 0 auto; margin-left: auto; align-self: center; }
    @media (max-width: 640px) { .acme { flex-wrap: wrap; } .acme > div { flex: 1 1 200px; } .acme > a { margin-left: 28px; } }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AcmeBannerComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); readonly state = new ActionState(); readonly missing = signal<string[]>([]);
  readonly permissions = new ResourcePermissions();
  readonly show = input(true);
  readonly ready = output<boolean>();
  readonly translateMissing = (key: string) => this.i18n.t(key);
  constructor() { void this.load(); }
  load(): Promise<void> { return this.state.run(async () => {
    this.ready.emit(false);
    const { acme } = await this.api.get('/settings', SettingsSchema);
    const missing = [...(!acme.email ? ['an email address'] : []), ...(!acme.tosAcceptedAt ? ['terms-of-service acceptance'] : [])];
    this.missing.set(missing); this.ready.emit(missing.length === 0);
  }); }
}
