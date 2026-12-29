import { ChangeDetectionStrategy, Component, computed, inject, input } from '@angular/core';
import type { ProposalFieldName, ProposalValue } from '@npc/shared';
import { I18nService } from '../core/i18n/i18n';
import { fieldTexts } from './proposal-text';
import type { ShownValue } from './proposal-text';

@Component({
  selector: 'app-proposal-value', standalone: true,
  template: `@if (list(); as items) { <ul>@for (item of items; track $index) {
      <li [class.changed]="item.changed">@if (!item.changed) { {{ item.text }} } @else if (side() === 'before') { <del>{{ item.text }}</del> } @else { <ins>{{ item.text }}</ins> }</li>
    }</ul> } @else { <span>{{ shown() }}</span> }`,
  styles: `:host { display: block; min-width: 0; overflow-wrap: anywhere; }
    :host(.code) { font-family: var(--font-mono); font-size: 12.5px; line-height: 21px; }
    ul { display: flex; flex-wrap: wrap; gap: var(--space-1); padding: 0; list-style: none; }
    li { max-width: 100%; padding: 1px 8px; border: 1px solid var(--color-border); border-radius: var(--radius-sm); background: var(--color-subtle); line-height: 20px; }
    ins { text-decoration: none; }
    li.changed:has(del) { border-color: transparent; background: var(--color-danger-subtle); color: var(--color-danger); }
    li.changed:has(ins) { border-color: transparent; background: var(--color-success-subtle); color: var(--color-success); font-weight: 600; }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '[class.code]': 'code()' },
})
export class ProposalValueComponent {
  private readonly i18n = inject(I18nService);
  readonly name = input.required<ProposalFieldName>();
  readonly value = input.required<ProposalValue>();
  readonly other = input<ProposalValue>();
  readonly side = input<'before' | 'after'>('after');
  readonly code = computed(() => fieldTexts[this.name()].code === true);
  readonly shown = computed(() => this.format(this.value()));
  readonly list = computed((): readonly { readonly text: string; readonly changed: boolean }[] | null => {
    const shown = this.shown(), other = this.other();
    if (typeof shown === 'string') return null;
    if (other === undefined) return shown.map(text => ({ text, changed: false }));
    const compared = this.format(other), kept = typeof compared === 'string' ? [] : compared;
    return shown.map(text => ({ text, changed: !kept.includes(text) }));
  });
  private format(value: ProposalValue): ShownValue { return fieldTexts[this.name()].format(value, this.i18n); }
}
