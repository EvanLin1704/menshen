import { I18nService, TranslatePipe, message } from '../../core/i18n/i18n';
import { inject, ChangeDetectionStrategy, Component } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ButtonComponent } from '../../ui/button/button';
import { IconComponent } from '../../ui/icon/icon';
import { PageHeaderComponent } from '../../ui/page-header/page-header';

@Component({
  selector: 'app-placeholder', standalone: true, imports: [TranslatePipe, RouterLink, ButtonComponent, IconComponent, PageHeaderComponent],
  templateUrl: './placeholder.html', styleUrl: './placeholder.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class PlaceholderComponent {
  readonly i18n = inject(I18nService);
  readonly header = { title: message('Coming next'), description: message('This page is not available yet.') };
}
