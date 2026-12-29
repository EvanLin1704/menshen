import { I18nService, TranslatePipe } from '../core/i18n/i18n';
import { inject, ChangeDetectionStrategy, Component, computed, effect, input, signal } from '@angular/core';
import type { FormControl } from '@angular/forms';
import { DomainName } from '@npc/shared';
import { punycodeDomain } from '../core/forms/zod-validator';
import { ButtonComponent } from '../ui/button/button';
import { IconComponent } from '../ui/icon/icon';

@Component({
  selector: 'app-domain-input', standalone: true, imports: [TranslatePipe, ButtonComponent, IconComponent],
  template: `<div class="field"><label [for]="inputId()">{{ 'Domain names' | t: i18n.language() }}</label>
    <div class="tags" [class.disabled]="disabled()" [class.invalid]="!!error() || !!invalid()">
      @for (domain of values(); track domain) { <span class="chip">{{ domain }}<button type="button" [disabled]="disabled()" [attr.aria-label]="'Remove domain {domain}' | t: i18n.language(): {domain}" (click)="remove($index)"><app-icon name="x" /></button></span> }
      <input #entry [id]="inputId()" [disabled]="disabled()" autocomplete="off" spellcheck="false" [placeholder]="values().length ? '' : ('example.com or *.example.com' | t: i18n.language())" (keydown)="key($event, entry)" (blur)="entry.value.trim() && add(entry)">
      <button appButton type="button" size="sm" variant="ghost" [disabled]="disabled()" (click)="add(entry)">{{ 'Add domain' | t: i18n.language() }}</button>
    </div>
    @if (error()) { <p class="error" role="alert">{{ (error()) | t: i18n.language() }}</p> } @else if (invalid()) { <p class="error">{{ (invalid()) | t: i18n.language() }}</p> } @else { <p class="hint">{{ 'Press Enter after each domain. International names are converted to ASCII punycode.' | t: i18n.language() }}</p> }
  </div>`,
  styles: `.tags { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; min-height: var(--control-height); padding: 3px 4px 3px 6px; border: 1px solid var(--color-border-strong); border-radius: var(--radius-sm); background: var(--color-surface); cursor: text; transition: border-color var(--motion-fast), box-shadow var(--motion-fast); }
    .tags:focus-within { border-color: var(--color-primary); box-shadow: 0 0 0 3px var(--color-focus-ring); }
    .tags.invalid { border-color: var(--color-danger); }
    .tags.disabled { background: var(--color-subtle); cursor: not-allowed; }
    .chip { background: var(--color-primary-subtle); border-color: transparent; color: var(--color-text); font-size: var(--font-size-label); }
    input { flex: 1 1 160px; min-width: 120px; min-height: 24px !important; padding: 0 4px !important; border: 0 !important; background: transparent !important; box-shadow: none !important; }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class DomainInputComponent {
  readonly i18n = inject(I18nService);
  readonly control = input.required<FormControl<string[]>>();
  readonly inputId = input('domain-entry');
  readonly invalid = input('');
  readonly error = signal('');
  private readonly version = signal(0);
  readonly values = computed(() => { this.version(); return this.control().value; });
  readonly disabled = computed(() => { this.version(); return this.control().disabled; });
  constructor() {
    effect(cleanup => {
      const subscription = this.control().events.subscribe(() => this.version.update(value => value + 1));
      cleanup(() => subscription.unsubscribe());
    });
  }
  key(event: KeyboardEvent, entry: HTMLInputElement): void {
    if (event.key === 'Enter' || event.key === ',' || event.key === ' ') { event.preventDefault(); if (entry.value.trim()) this.add(entry); }
    else if (event.key === 'Backspace' && entry.value === '' && this.values().length) this.remove(this.values().length - 1);
  }
  add(entry: HTMLInputElement): void {
    if (this.control().disabled) return;
    const domain = punycodeDomain(entry.value.trim().replace(/,$/, ''));
    const result = DomainName.safeParse(domain, { jitless: true });
    const values = this.control().value;
    if (!result.success) { this.error.set(result.error.issues[0]?.message ?? 'Invalid domain.'); return; }
    if (values.includes(domain) || values.length >= 100) { this.error.set('Provide 1–100 unique domain names.'); return; }
    this.error.set(''); this.control().setValue([...values, domain]); this.control().markAsTouched(); this.control().markAsDirty(); entry.value = '';
  }
  remove(index: number): void { this.control().setValue(this.control().value.filter((_, i) => i !== index)); this.control().markAsTouched(); this.control().markAsDirty(); }
}
