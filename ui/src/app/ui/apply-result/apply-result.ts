import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { inject, ChangeDetectionStrategy, Component, input } from '@angular/core';
import type { ApplyResult } from '@npc/shared';
import { IconComponent } from '../icon/icon';

@Component({
  imports: [TranslatePipe, IconComponent],
  selector: 'app-apply-result', standalone: true,
  template: `@if (result(); as apply) { <section aria-live="polite" [attr.data-status]="failed(apply) ? 'failed' : 'ok'"><app-icon [name]="failed(apply) ? 'circle-alert' : 'circle-check'" /><div class="text"><h3>{{ 'nginx: {value1}' | t: i18n.language(): {value1: ((apply.status) | t: i18n.language())} }} <span>{{ 'Generation: {value1}' | t: i18n.language(): {value1: (apply.generationId ?? ('none' | t: i18n.language()))} }}</span></h3>@if (apply.error) { <p>{{ (apply.error) | t: i18n.language() }}</p> }@if (apply.nginxTestOutput) { @if (failed(apply)) { <pre>{{ apply.nginxTestOutput }}</pre> } @else { <details><summary>{{ 'nginx -t output' | t: i18n.language() }}</summary><pre>{{ apply.nginxTestOutput }}</pre></details> } }</div></section> }`,
  styleUrl: './apply-result.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ApplyResultComponent {
  readonly i18n = inject(I18nService); readonly result = input<ApplyResult | null>(null);
  failed(apply: ApplyResult): boolean { return apply.status === 'failed' || apply.status === 'rolled_back'; }
}
