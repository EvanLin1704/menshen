import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import type { Translation } from '../../core/i18n/i18n';
import { inject, ChangeDetectionStrategy, Component, input } from '@angular/core';
import { IconComponent } from '../icon/icon';
import type { IconName } from '../icon/icon-names';

@Component({
  imports: [TranslatePipe, IconComponent],
  selector: 'app-data-table', standalone: true,
  templateUrl: './data-table.html', styleUrl: './data-table.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class DataTableComponent {
  readonly i18n = inject(I18nService);
  readonly caption = input.required<string>();
  readonly empty = input(true);
  readonly columns = input(1);
  readonly emptyMessage = input<Translation>('No records yet.');
  readonly emptyHint = input<Translation>('');
  readonly emptyIcon = input<IconName>('list');
}
