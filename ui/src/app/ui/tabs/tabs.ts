import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import type { Translation } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, ElementRef, effect, inject, input, model } from '@angular/core';

export interface TabItem { readonly id: string; readonly label: Translation; readonly invalid?: boolean; readonly count?: number | null; readonly hidden?: boolean; }

@Component({
  selector: 'app-tabs', standalone: true, imports: [TranslatePipe],
  template: `<div class="tabs" role="tablist" [attr.aria-label]="(label()) | t: i18n.language()">
    @for (tab of visible(); track tab.id) {
      <button type="button" role="tab" [id]="prefix() + '-tab-' + tab.id" [attr.aria-selected]="selected() === tab.id" [attr.aria-controls]="prefix() + '-panel-' + tab.id" [tabindex]="selected() === tab.id ? 0 : -1" (click)="selected.set(tab.id)" (keydown)="key($event)">{{ (tab.label) | t: i18n.language() }}@if (tab.count) { <span class="count">{{ tab.count }}</span> }@if (tab.invalid) { <span class="dot-error" [attr.aria-label]="'Has errors' | t: i18n.language()"></span> }</button>
    }
  </div>`,
  styles: `:host { display: block; }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class TabsComponent {
  readonly i18n = inject(I18nService);
  readonly tabs = input.required<readonly TabItem[]>();
  readonly label = input<Translation>('Sections');
  readonly prefix = input('tabs');
  readonly selected = model.required<string>();
  private readonly host = inject(ElementRef<HTMLElement>);
  constructor() {
    let initial = true;
    effect(() => {
      const id = `${this.prefix()}-tab-${this.selected()}`;
      if (initial) { initial = false; return; }
      queueMicrotask(() => (this.host.nativeElement as HTMLElement).querySelector<HTMLElement>(`[id="${id}"]`)?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' }));
    });
  }
  visible(): readonly TabItem[] { return this.tabs().filter(tab => !tab.hidden); }
  key(event: KeyboardEvent): void {
    if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
    const tabs = this.visible(), index = tabs.findIndex(tab => tab.id === this.selected());
    const next = tabs[(index + (event.key === 'ArrowRight' ? 1 : -1) + tabs.length) % tabs.length];
    if (!next) return;
    this.selected.set(next.id);
    const list = (event.currentTarget as HTMLElement | null)?.parentElement;
    queueMicrotask(() => list?.querySelector<HTMLElement>('[aria-selected=true]')?.focus());
    event.preventDefault();
  }
}
