import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import type { Translation } from '../../core/i18n/i18n';
import { inject, ChangeDetectionStrategy, Component, effect, input, output, viewChild } from '@angular/core';
import type { ElementRef } from '@angular/core';
import { ButtonComponent } from '../button/button';
import { IconComponent } from '../icon/icon';

@Component({
  selector: 'app-dialog', standalone: true, imports: [TranslatePipe, ButtonComponent, IconComponent],
  templateUrl: './dialog.html', styleUrl: './dialog.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class DialogComponent {
  readonly i18n = inject(I18nService);
  readonly title = input.required<Translation>();
  readonly subtitle = input<Translation>('');
  readonly dialogId = input.required<string>();
  readonly size = input<'sm' | 'md' | 'lg' | 'xl'>('sm');
  readonly open = input<boolean | undefined>(undefined);
  readonly canClose = input<(() => boolean | Promise<boolean>) | null>(null);
  readonly dismissed = output<void>();
  private readonly dialog = viewChild.required<ElementRef<HTMLDialogElement>>('dialog');

  constructor() {
    effect(() => {
      const open = this.open();
      if (open === true) queueMicrotask(() => this.show());
      if (open === false) queueMicrotask(() => this.close());
    });
  }
  show(): void {
    const dialog = this.dialog().nativeElement;
    if (dialog.hasAttribute('open')) return;
    if (typeof dialog.showModal === 'function') dialog.showModal(); else dialog.setAttribute('open', '');
  }
  close(): void {
    const dialog = this.dialog().nativeElement;
    if (!dialog.hasAttribute('open')) return;
    if (typeof dialog.close === 'function') dialog.close(); else { dialog.removeAttribute('open'); dialog.dispatchEvent(new Event('close')); }
  }
  async requestClose(): Promise<void> {
    const guard = this.canClose();
    if (guard && !await guard()) return;
    this.close();
  }
  onCancel(event: Event): void { event.preventDefault(); void this.requestClose(); }
}
