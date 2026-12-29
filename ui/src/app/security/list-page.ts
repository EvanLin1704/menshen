import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import { ActivatedRoute } from '@angular/router';
import type { TranslationKey } from '../core/i18n/i18n';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { SecurityOperationsComponent } from './operations';

@Component({
  selector: 'app-security-list-page', standalone: true, imports: [PageHeaderComponent, SecurityOperationsComponent],
  template: `<div class="page"><app-page-header [title]="title" [description]="description" /><app-security-operations /></div>`,
  styles: `.page { grid-template-columns: minmax(0, 1fr); gap: var(--space-4); }`, changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SecurityListPageComponent {
  private readonly data = inject(ActivatedRoute).snapshot.data;
  readonly title = this.data['title'] as TranslationKey;
  readonly description = this.data['description'] as TranslationKey;
}
