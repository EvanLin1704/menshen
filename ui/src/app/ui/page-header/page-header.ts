import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import type { Translation } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, input } from '@angular/core';

@Component({
  selector: 'app-page-header', standalone: true, imports: [TranslatePipe],
  template: `<div class="titles"><h1>{{ (title()) | t: i18n.language() }}</h1>@if (description()) { <p>{{ (description()) | t: i18n.language() }}</p> }<ng-content select="[header-meta]" /></div><div class="actions"><ng-content /></div>`,
  styles: `:host { display: flex; flex-wrap: wrap; align-items: flex-end; justify-content: space-between; gap: var(--space-3) var(--space-4); }
    .titles { display: grid; gap: var(--space-1); min-width: 0; }
    p { color: var(--color-muted); max-width: 72ch; }
    .actions { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
    .actions:empty { display: none; }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class PageHeaderComponent {
  readonly i18n = inject(I18nService);
  readonly title = input.required<Translation>();
  readonly description = input<Translation>('');
}
