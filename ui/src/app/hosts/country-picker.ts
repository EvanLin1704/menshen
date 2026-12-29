import { I18nService, TranslatePipe } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, effect, inject, input, signal } from '@angular/core';
import type { FormControl } from '@angular/forms';
import { CountryCode } from '@npc/shared';
import { IconComponent } from '../ui/icon/icon';

@Component({
  selector: 'app-country-picker', standalone: true, imports: [TranslatePipe, IconComponent],
  template: `<div class="picker" [class.disabled]="disabled()">
    <div class="chips selected">@for (code of selected(); track code) { <span class="chip">{{ name(code) }} <span class="faint">{{ code }}</span><button type="button" [disabled]="disabled()" [attr.aria-label]="'Remove {name}' | t: i18n.language(): {name: name(code)}" (click)="toggle(code)"><app-icon name="x" /></button></span> } @empty { <span class="faint">{{ 'No countries selected.' | t: i18n.language() }}</span> }</div>
    <div class="search"><app-icon name="search" /><input type="search" [id]="inputId() + '-search'" [disabled]="disabled()" [placeholder]="'Search countries' | t: i18n.language()" [attr.aria-label]="'Search countries' | t: i18n.language()" (input)="query.set($any($event.target).value)"></div>
    <div class="list" [id]="inputId()" role="group" [attr.aria-label]="'Countries (ISO 3166-1)' | t: i18n.language()">@for (code of filtered(); track code) { <label><input type="checkbox" [value]="code" [checked]="selected().has(code)" [disabled]="disabled()" (change)="toggle(code)"><span>{{ name(code) }}</span><span class="code">{{ code }}</span></label> } @empty { <p class="faint">{{ 'No country matches.' | t: i18n.language() }}</p> }</div>
  </div>`,
  styles: `.picker { display: grid; gap: var(--space-2); }
    .selected { min-height: 24px; align-items: center; }
    .search { position: relative; } .search app-icon { position: absolute; left: 10px; top: 50%; transform: translateY(-50%); color: var(--color-faint); pointer-events: none; } .search input { padding-left: 34px; }
    .list { display: grid; grid-template-columns: repeat(auto-fill, minmax(180px, 1fr)); gap: 2px var(--space-2); max-height: 200px; overflow: auto; padding: var(--space-2); border: 1px solid var(--color-border-strong); border-radius: var(--radius-sm); }
    .list label { display: flex; align-items: center; gap: var(--space-2); min-height: 28px; padding: 0 var(--space-2); border-radius: 4px; cursor: pointer; }
    .list label:hover { background: var(--color-hover); }
    .list label span:first-of-type { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .code { color: var(--color-faint); font-family: var(--font-mono); font-size: 11px; }
    .disabled { opacity: .65; }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class CountryPickerComponent {
  readonly i18n = inject(I18nService);
  readonly control = input.required<FormControl<string[]>>();
  readonly inputId = input('geo-countries');
  readonly query = signal('');
  private readonly version = signal(0);
  readonly selected = computed(() => { this.version(); return new Set(this.control().value); });
  readonly disabled = computed(() => { this.version(); return this.control().disabled; });
  private readonly names = computed(() => {
    let display: Intl.DisplayNames | null = null;
    try { display = new Intl.DisplayNames([this.i18n.locale()], { type: 'region' }); } catch { }
    return new Map(CountryCode.options.map(code => [code, display?.of(code) ?? code]));
  });
  readonly filtered = computed(() => {
    const query = this.query().trim().toLowerCase();
    return CountryCode.options.filter(code => !query || code.toLowerCase().includes(query) || this.name(code).toLowerCase().includes(query));
  });
  constructor() {
    effect(cleanup => {
      const subscription = this.control().events.subscribe(() => this.version.update(value => value + 1));
      cleanup(() => subscription.unsubscribe());
    });
  }
  name(code: string): string { return this.names().get(code as typeof CountryCode.options[number]) ?? code; }
  toggle(code: string): void {
    const control = this.control();
    if (control.disabled) return;
    const values = control.value;
    control.setValue(values.includes(code) ? values.filter(value => value !== code) : [...values, code].sort());
    control.markAsDirty(); control.markAsTouched(); this.version.update(value => value + 1);
  }
}
