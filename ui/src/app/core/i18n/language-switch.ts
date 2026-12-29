import { ChangeDetectionStrategy, Component, inject, input } from '@angular/core';
import { I18nService, TranslatePipe } from './i18n';
import { languageNames, languageTags, languages, parseLanguage } from '@npc/shared/languages';

@Component({
  selector: 'app-language-switch', standalone: true, imports: [TranslatePipe],
  template: `<label><span [class.visually-hidden]="compact()">{{ 'Language' | t: i18n.language() }}</span><select #language (change)="choose(language.value)">@for (value of languages; track value) { <option [value]="value" [lang]="tags[value]" [selected]="value === i18n.language()">{{ names[value] }}</option> }</select></label>`,
  styles: `.visually-hidden { position: absolute; width: 1px; height: 1px; margin: -1px; overflow: hidden; clip-path: inset(50%); white-space: nowrap; } label { display: inline-flex; align-items: center; gap: var(--space-2); } select { width: auto; min-width: 112px; }
    :host(.compact) select { min-width: 0; height: 32px; min-height: 32px; padding: 0 28px 0 10px; border-color: transparent; background-color: transparent; background-position: right 8px center; box-shadow: none; font-weight: 500; }
    :host(.compact) select:hover { border-color: transparent; background-color: var(--color-hover); }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '[class.compact]': 'compact()' },
})
export class LanguageSwitchComponent {
  readonly i18n = inject(I18nService);
  readonly languages = languages;
  readonly names = languageNames;
  readonly tags = languageTags;
  readonly compact = input(false);
  choose(value: string): void { const language = parseLanguage(value); if (language) this.i18n.setLanguage(language); }
}
