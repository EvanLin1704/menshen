import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { inject, ChangeDetectionStrategy, Component, computed, input } from '@angular/core';
import { areaPath, linePath } from './chart';

@Component({
  imports: [TranslatePipe],
  selector: 'app-sparkline', standalone: true,
  template: `<svg viewBox="0 0 160 32" preserveAspectRatio="none" role="img" [attr.aria-label]="(label()) | t: i18n.language()"><title>{{ (label()) | t: i18n.language() }}</title><path class="area" [attr.d]="area()" /><path class="line" [attr.d]="path()" /></svg>`,
  styleUrls: ['./palette.css', './sparkline.css'], changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SparklineComponent {
  readonly i18n = inject(I18nService);
  readonly values = input<readonly (number | null)[]>([]); readonly label = input('Requests over time');
  private readonly max = computed(() => Math.max(1, ...this.values().filter((value): value is number => value !== null)));
  private readonly x = (i: number) => 1 + i * 158 / Math.max(1, this.values().length - 1);
  private readonly y = (value: number) => 30 - value / this.max() * 27;
  readonly path = computed(() => linePath(this.values(), this.x, this.y));
  readonly area = computed(() => areaPath(this.values(), this.x, this.y, 32));
}
