import type { Translation } from '../../core/i18n/i18n';
import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, ElementRef, Injectable, effect, inject, input, signal, viewChild } from '@angular/core';
import { DialogComponent } from '../dialog/dialog';
import { ButtonComponent } from '../button/button';
import { IconComponent } from '../icon/icon';

export interface ConfirmOptions {
  title: string;
  message: Translation;
  confirmLabel: string;
  danger?: boolean;
}

@Injectable({ providedIn: 'root' })
export class ConfirmService {
  readonly request = signal<ConfirmOptions | null>(null);
  private resolvePending: ((answer: boolean) => void) | null = null;
  private trigger: HTMLElement | null = null;

  ask(options: ConfirmOptions): Promise<boolean> {
    if (this.resolvePending) return Promise.resolve(false);
    const active = document.activeElement;
    this.trigger = active && typeof (active as HTMLElement).focus === 'function' ? active as HTMLElement : null;
    return new Promise(resolve => {
      this.resolvePending = resolve;
      this.request.set({ ...options, danger: options.danger ?? true });
    });
  }

  complete(answer: boolean): void {
    const resolve = this.resolvePending;
    if (!resolve) return;
    this.resolvePending = null;
    this.request.set(null);
    const trigger = this.trigger;
    this.trigger = null;
    resolve(answer);
    queueMicrotask(() => { if (trigger?.isConnected) trigger.focus(); });
  }
}

@Component({
  selector: 'app-confirm', standalone: true, imports: [TranslatePipe, DialogComponent, ButtonComponent, IconComponent],
  templateUrl: './confirm.html', styleUrl: './confirm.css',
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class ConfirmComponent {
  readonly i18n = inject(I18nService);
  readonly title = input('');
  readonly message = input<Translation>('');
  readonly confirmLabel = input('Confirm');
  readonly danger = input(true);
  private readonly confirmation = inject(ConfirmService);
  private readonly dialog = viewChild.required(DialogComponent);
  private readonly host = inject(ElementRef<HTMLElement>);
  private answer: boolean | null = null;

  constructor() {
    effect(() => {
      const request = this.confirmation.request();
      if (!request) return;
      queueMicrotask(() => {
        if (this.confirmation.request() !== request) return;
        this.dialog().show();
        (this.host.nativeElement as HTMLElement).querySelector<HTMLButtonElement>('[data-confirm-cancel]')?.focus();
      });
    });
  }

  accept(): void { this.answer = true; this.dialog().close(); }
  cancel(): void { this.answer = false; this.dialog().close(); }
  dismissed(): void {
    this.confirmation.complete(this.answer ?? false);
    this.answer = null;
  }
}
