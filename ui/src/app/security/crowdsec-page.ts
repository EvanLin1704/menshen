import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { I18nService, TranslatePipe } from '../core/i18n/i18n';
import { SecurityOperationsComponent } from './operations';
import { SecuritySettingsComponent } from './settings';

@Component({
  selector: 'app-security-crowdsec-page', standalone: true, imports: [TranslatePipe, SecurityOperationsComponent, SecuritySettingsComponent],
  template: `<app-security-settings />
  <section><header><h2>{{ 'CrowdSec hub' | t: i18n.language() }}</h2><p>{{ 'Rules, scenarios and parsers that CrowdSec and the WAF use.' | t: i18n.language() }}</p></header><app-security-operations /></section>`,
  styles: `:host { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-6); min-width: 0; }
    section { display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--space-3); }
    h2 { font-size: var(--font-size-section); font-weight: 650; } p { color: var(--color-muted); font-size: var(--font-size-small); }`, changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SecurityCrowdsecPageComponent { readonly i18n = inject(I18nService); }
