import { I18nService, TranslatePipe } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { inject, ChangeDetectionStrategy, Component, DestroyRef, ElementRef, afterNextRender } from '@angular/core';
import { NavigationEnd, Router, RouterLink, RouterLinkActive, RouterOutlet } from '@angular/router';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { securityPages } from './security.routes';

@Component({
  selector: 'app-security-layout', standalone: true, imports: [TranslatePipe, RouterLink, RouterLinkActive, RouterOutlet, PageHeaderComponent],
  template: `<div class="page">
    <app-page-header [title]="title" [description]="description" />
    <nav class="tabs" [attr.aria-label]="'Security categories' | t: i18n.language()">@for (page of pages; track page[0]) { <a [routerLink]="['/security', page[0]]" routerLinkActive="active" ariaCurrentWhenActive="page">{{ (page[1]) | t: i18n.language() }}</a> }</nav>
    <router-outlet />
  </div>`,
  styles: `.page { grid-template-columns: minmax(0, 1fr); gap: var(--space-4); } .tabs { margin-top: calc(-1 * var(--space-1)); } router-outlet { display: none; }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SecurityLayoutComponent {
  readonly i18n = inject(I18nService); readonly pages = securityPages;
  readonly title: TranslationKey = 'Security settings';
  readonly description: TranslationKey = 'WAF, IPS, CrowdSec, visitor IP and admin access, each in its own category.';
  constructor() {
    const host = inject<ElementRef<HTMLElement>>(ElementRef), reveal = () => {
      const active = host.nativeElement.querySelector<HTMLElement>('.tabs > a.active');
      if (typeof active?.scrollIntoView === 'function') active.scrollIntoView({ block: 'nearest', inline: 'nearest' });
    };
    afterNextRender(reveal);
    const subscription = inject(Router).events.subscribe(event => { if (event instanceof NavigationEnd) queueMicrotask(reveal); });
    inject(DestroyRef).onDestroy(() => subscription.unsubscribe());
  }
}
