import { ChangeDetectionStrategy, Component, inject, input, output, signal, viewChild } from '@angular/core';
import type { ElementRef } from '@angular/core';
import { I18nService, TranslatePipe } from '../core/i18n/i18n';
import { ButtonComponent } from '../ui/button/button';
import { IconComponent } from '../ui/icon/icon';

@Component({
  selector: 'app-copy-field', standalone: true, imports: [TranslatePipe, ButtonComponent, IconComponent],
  template: `<span class="label" [id]="fieldId() + '-label'">{{ label() }}</span>
    <code #text>{{ value() }}</code>
    <button appButton type="button" [id]="fieldId() + '-copy'" (click)="copy()"><app-icon [name]="done() ? 'check' : 'copy'" />{{ (done() ? 'Copied' : 'Copy') | t: i18n.language() }}<span class="sr-only"> {{ label() }}</span></button>
    <span class="sr-only" role="status">{{ (done() ? 'Copied to clipboard.' : '') | t: i18n.language() }}</span>
    @if (error()) { <p role="alert">{{ (error()) | t: i18n.language() }}</p> }`,
  styleUrl: './copy-field.css', changeDetection: ChangeDetectionStrategy.OnPush,
  host: { role: 'group', '[attr.aria-labelledby]': "fieldId() + '-label'" },
})
export class CopyFieldComponent {
  readonly i18n = inject(I18nService);
  readonly fieldId = input.required<string>();
  readonly label = input.required<string>();
  readonly value = input.required<string>();
  readonly copied = output<void>();
  readonly done = signal(false);
  readonly error = signal('');
  private readonly text = viewChild.required<ElementRef<HTMLElement>>('text');

  async copy(): Promise<void> {
    this.error.set('');
    const copied = await this.write();
    this.done.set(copied);
    if (copied) this.copied.emit();
    else this.error.set('Copy failed. Select the text and copy it manually.');
  }
  private async write(): Promise<boolean> {
    try { await navigator.clipboard.writeText(this.value()); return true; }
    catch {
      getSelection()?.selectAllChildren(this.text().nativeElement);
      try { return document.execCommand('copy'); } catch { return false; }
    }
  }
}
