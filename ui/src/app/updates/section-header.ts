import { I18nService, TranslatePipe } from '../core/i18n/i18n';
import type { Translation } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, input } from '@angular/core';
import { RouterLink, RouterLinkActive } from '@angular/router';
import { PageHeaderComponent } from '../ui/page-header/page-header';

@Component({
  selector: 'app-section-header', standalone: true, imports: [TranslatePipe, RouterLink, RouterLinkActive, PageHeaderComponent],
  template: `<app-page-header [title]="title()" [description]="description()"><ng-content /></app-page-header>
    <nav class="tabs" [attr.aria-label]="(label()) | t: i18n.language()">@for (page of pages(); track page[0]) {<a [routerLink]="[base(), page[0]]" routerLinkActive="active" ariaCurrentWhenActive="page">{{ (page[1]) | t: i18n.language() }}</a>}</nav>`,
  styles: `:host { display: grid; gap: var(--space-4); min-width: 0; }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SectionHeaderComponent {
  readonly i18n = inject(I18nService);
  readonly title = input.required<Translation>();
  readonly description = input<Translation>('');
  readonly label = input.required<Translation>();
  readonly base = input.required<string>();
  readonly pages = input.required<readonly (readonly [string, string])[]>();
}
