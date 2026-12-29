import type { Translation } from '../../core/i18n/i18n';
import { Injectable, signal } from '@angular/core';

export type ToastTone = 'info' | 'success' | 'error';
interface ToastMessage { id: number; message: Translation; tone: ToastTone; }

@Injectable({ providedIn: 'root' })
export class ToastService {
  private nextId = 0;
  private readonly messages = signal<readonly ToastMessage[]>([]);
  readonly items = this.messages.asReadonly();

  show(message: Translation, tone: ToastTone = 'info'): void {
    const id = this.nextId++;
    this.messages.update(items => [...items, { id, message, tone }]);
    if (tone === 'success') setTimeout(() => this.dismiss(id), 5000);
  }
  dismiss(id: number): void { this.messages.update(items => items.filter(item => item.id !== id)); }
}
