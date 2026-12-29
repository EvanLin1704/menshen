import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { inject, ChangeDetectionStrategy, Component, input, output } from '@angular/core';
import { ButtonComponent } from '../button/button';
@Component({
  selector: 'app-pagination', standalone: true, imports: [TranslatePipe, ButtonComponent],
  template: `<nav [attr.aria-label]="'Pagination' | t: i18n.language()"><button appButton type="button" size="sm" [disabled]="busy() || page() <= 1" (click)="changed.emit(page() - 1)">{{ 'Previous' | t: i18n.language() }}</button><span>{{ 'Page {value1} · {value2} records' | t: i18n.language(): {value1: (i18n.number(page())), value2: (i18n.number(total()))} }}</span><button appButton type="button" size="sm" [disabled]="busy() || page() * perPage() >= total()" (click)="changed.emit(page() + 1)">{{ 'Next' | t: i18n.language() }}</button></nav>`,
  styleUrl: './pagination.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class PaginationComponent {
  readonly i18n = inject(I18nService);
  readonly page = input(1); readonly perPage = input(50); readonly total = input(0); readonly busy = input(false);
  readonly changed = output<number>();
}
