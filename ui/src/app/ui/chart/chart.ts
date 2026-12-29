import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
/* eslint-disable security/detect-object-injection -- Numeric indexes address chart arrays, never arbitrary object properties. */
import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, afterNextRender, computed, inject, input, signal } from '@angular/core';
import { ButtonComponent } from '../button/button';
import { IconComponent } from '../icon/icon';

export interface ChartSeries { key: string; label: string; slot: 1 | 2 | 3; values: readonly (number | null)[]; overflow?: readonly boolean[]; }
export function linePath(values: readonly (number | null)[], x: (i: number) => number, y: (value: number) => number): string {
  let drawing = false;
  return values.map((value, i) => {
    if (value === null) { drawing = false; return ''; }
    const command = drawing ? 'L' : 'M'; drawing = true;
    return `${command}${x(i).toFixed(2)},${y(value).toFixed(2)}`;
  }).join(' ');
}
export function areaPath(values: readonly (number | null)[], x: (i: number) => number, y: (value: number) => number, baseline: number): string {
  const runs: number[][] = [];
  values.forEach((value, i) => {
    if (value === null) return;
    const run = runs.at(-1);
    if (run && run.at(-1) === i - 1) run.push(i); else runs.push([i]);
  });
  return runs.map(run => {
    const first = run[0]!, last = run.at(-1)!;
    const top = run.map(i => `L${x(i).toFixed(2)},${y(values[i]!).toFixed(2)}`).join(' ');
    return `M${x(first).toFixed(2)},${baseline} ${top} L${x(last).toFixed(2)},${baseline} Z`;
  }).join(' ');
}
export function niceTicks(maximum: number, integer: boolean, count = 4): number[] {
  const top = maximum > 0 ? maximum : 1;
  const raw = top / count, power = 10 ** Math.floor(Math.log10(raw));
  let step = [1, 2, 2.5, 5, 10].map(factor => factor * power).find(candidate => candidate >= raw) ?? 10 * power;
  if (integer) step = Math.max(1, Math.ceil(step));
  const steps = Math.max(1, Math.ceil(top / step - 1e-9));
  return Array.from({ length: steps + 1 }, (_, i) => Number((i * step).toPrecision(12)));
}
export function formatBytes(value: number, locale: string): string {
  const units = ['kilobyte', 'megabyte', 'gigabyte', 'terabyte'] as const;
  if (Math.abs(value) < 1000) return `${new Intl.NumberFormat(locale, { maximumFractionDigits: 0 }).format(value)} B`;
  let scaled = value / 1000, unit = 0;
  while (Math.abs(scaled) >= 1000 && unit < units.length - 1) { scaled /= 1000; unit++; }
  return new Intl.NumberFormat(locale, { style: 'unit', unit: units[unit], maximumSignificantDigits: 3 }).format(scaled);
}

@Component({
  selector: 'app-chart', standalone: true, imports: [TranslatePipe, ButtonComponent, IconComponent],
  templateUrl: './chart.html', styleUrls: ['./palette.css', './chart.css'], changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '[attr.aria-busy]': 'loading()' },
})
export class ChartComponent {
  readonly i18n = inject(I18nService);
  readonly title = input.required<string>(); readonly unit = input('');
  readonly times = input<readonly string[]>([]); readonly series = input<readonly ChartSeries[]>([]); readonly loading = input(false);
  readonly area = input(true);
  readonly table = signal(false); readonly width = signal(320); readonly active = signal<number | null>(null);
  private readonly element = inject(ElementRef<HTMLElement>); private readonly destroy = inject(DestroyRef);
  readonly left = 44; readonly top = 12; readonly bottom = 184; readonly height = 212;
  readonly labelled = computed(() => this.series().length >= 2);
  readonly right = computed(() => Math.max(this.left + 20, this.width() - (this.labelled() ? 76 : 12)));
  private readonly values = computed(() => this.series().flatMap(series => series.values.filter((n): n is number => n !== null)));
  readonly scale = computed(() => niceTicks(Math.max(0, ...this.values()), this.values().every(Number.isInteger)));
  readonly maximum = computed(() => this.scale().at(-1) ?? 1);
  readonly empty = computed(() => !this.series().some(series => series.values.some(value => value !== null)));
  readonly ticks = computed(() => this.scale().map(value => ({ value, y: this.y(value) })));
  readonly lines = computed(() => this.series().map(series => ({
    ...series, path: linePath(series.values, i => this.x(i), value => this.y(value)),
    dots: series.values.flatMap((value, i) => value !== null && (series.values[i - 1] ?? null) === null && (series.values[i + 1] ?? null) === null ? [{ x: this.x(i), y: this.y(value) }] : []),
    area: this.area() && this.series().length === 1 ? areaPath(series.values, i => this.x(i), value => this.y(value), this.bottom) : '',
  })));
  readonly ends = computed(() => {
    const ends = this.series().flatMap(series => {
      const index = series.values.map((value, index) => value === null ? -1 : index).filter(index => index >= 0).pop() ?? -1, value = series.values[index];
      return value === undefined || value === null ? [] : [{ key: series.key, label: series.label, slot: series.slot, x: this.x(index), y: this.y(value), labelY: this.y(value) }];
    }).sort((a, b) => a.y - b.y);
    let last = this.top - 18;
    for (const end of ends) { end.labelY = Math.max(end.y, last + 18); last = end.labelY; }
    const shift = Math.max(0, last - this.bottom);
    return ends.map(end => ({ ...end, labelY: end.labelY - shift }));
  });
  readonly timeTicks = computed(() => {
    const times = this.times(), count = Math.min(times.length, this.width() >= 640 ? 5 : this.width() >= 400 ? 3 : 2);
    if (!count) return [];
    const indexes = count === 1 ? [0] : [...new Set(Array.from({ length: count }, (_, k) => Math.round(k * (times.length - 1) / (count - 1))))];
    return indexes.map((index, k) => ({ index, x: this.x(index), anchor: k === 0 && indexes.length > 1 ? 'start' : k === indexes.length - 1 && indexes.length > 1 ? 'end' : 'middle', label: this.axisTime(times[index]!) }));
  });
  readonly markers = computed(() => {
    const index = this.active();
    if (index === null) return [];
    return this.series().flatMap(series => { const value = series.values[index]; return value === undefined || value === null ? [] : [{ key: series.key, slot: series.slot, y: this.y(value) }]; });
  });
  readonly activeTime = computed(() => this.times()[this.active() ?? -1] ?? null);
  readonly number = (value: number) => this.unit() === 'B' ? formatBytes(value, this.i18n.locale()) : this.i18n.number(value, { notation: 'compact', maximumFractionDigits: 1 });
  constructor() {
    afterNextRender(() => {
      const element = this.element.nativeElement as HTMLElement;
      const measure = () => this.width.set(Math.max(160, Math.round(element.getBoundingClientRect().width)));
      measure();
      if (typeof ResizeObserver !== 'undefined') {
        const observer = new ResizeObserver(measure); observer.observe(element); this.destroy.onDestroy(() => observer.disconnect());
      }
    });
  }
  x(index: number): number { return this.left + index * (this.right() - this.left) / Math.max(1, this.times().length - 1); }
  y(value: number): number { return this.bottom - value / this.maximum() * (this.bottom - this.top); }
  time(value: string): string { return this.i18n.date(value, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' }) ?? '';  }
  axisTime(value: string): string {
    const times = this.times(), span = times.length > 1 ? Date.parse(times.at(-1)!) - Date.parse(times[0]!) : 0;
    return this.i18n.date(value, span <= 26 * 3_600_000 ? { hour: '2-digit', minute: '2-digit' } : { month: 'numeric', day: 'numeric' }) ?? '';
  }
  value(series: ChartSeries, index: number): string {
    const value = series.values[index];
    if (value === undefined || value === null) return this.i18n.t('No sample');
    const text = this.unit() === 'B' ? formatBytes(value, this.i18n.locale()) : `${this.i18n.number(value, { maximumFractionDigits: 1 })}${this.unit() ? ' ' + this.i18n.t(this.unit()) : ''}`;
    return `${series.overflow?.[index] ? '>' : ''}${text}`;
  }
  hover(event: PointerEvent): void {
    const svg = (event.currentTarget as SVGElement).ownerSVGElement;
    if (!svg) return;
    const box = svg.getBoundingClientRect(), x = (event.clientX - box.left) * this.width() / (box.width || this.width());
    this.active.set(Math.max(0, Math.min(this.times().length - 1, Math.round((x - this.left) / (this.right() - this.left) * (this.times().length - 1)))));
  }
  key(event: KeyboardEvent, index: number): void {
    let next: number;
    switch (event.key) {
      case 'ArrowRight': next = Math.min(this.times().length - 1, index + 1); break;
      case 'ArrowLeft': next = Math.max(0, index - 1); break;
      case 'Home': next = 0; break;
      case 'End': next = this.times().length - 1; break;
      default: return;
    }
    event.preventDefault(); this.active.set(next);
    (this.element.nativeElement as HTMLElement).querySelector<SVGElement>(`[data-point="${next}"]`)?.focus();
  }
}
