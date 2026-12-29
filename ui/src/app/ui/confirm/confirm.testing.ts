import { TestBed } from '@angular/core/testing';
import { ChangeDetectionStrategy, Component, inject } from '@angular/core';
import type { ComponentFixture } from '@angular/core/testing';
import { afterEach, expect, vi } from 'vitest';
import { ConfirmComponent, ConfirmService } from './confirm';

@Component({
  standalone: true, imports: [ConfirmComponent], changeDetection: ChangeDetectionStrategy.OnPush,
  template: `<button id="confirm-test-trigger" type="button" (click)="open()">Open confirmation</button>
    <app-confirm [title]="confirmation.request()?.title ?? ''" [message]="confirmation.request()?.message ?? ''"
      [confirmLabel]="confirmation.request()?.confirmLabel ?? 'Confirm'" [danger]="confirmation.request()?.danger ?? true" />`,
})
export class ConfirmTestHost {
  readonly confirmation = inject(ConfirmService);
  lastAsk: Promise<boolean> | null = null;
  open(): void { this.lastAsk = this.confirmation.ask({ title: 'Delete host', message: 'Delete example.test?', confirmLabel: 'Delete host' }); }
}

const originalDialogMethods = new Map<string, PropertyDescriptor | undefined>();
function mockDialogMethod(name: string, value: (this: HTMLDialogElement) => void): void {
  if (!originalDialogMethods.has(name)) originalDialogMethods.set(name, Object.getOwnPropertyDescriptor(HTMLDialogElement.prototype, name));
  Object.defineProperty(HTMLDialogElement.prototype, name, { configurable: true, writable: true, value });
}

afterEach(() => {
  for (const [name, descriptor] of originalDialogMethods) {
    if (descriptor) Object.defineProperty(HTMLDialogElement.prototype, name, descriptor);
    else Reflect.deleteProperty(HTMLDialogElement.prototype, name);
  }
  originalDialogMethods.clear();
});

export async function mountConfirm(): Promise<ComponentFixture<ConfirmTestHost>> {
  mockDialogMethod('showModal', function (this: HTMLDialogElement) { this.open = true; });
  mockDialogMethod('close', function (this: HTMLDialogElement) {
    if (!this.open) return;
    this.open = false;
    this.dispatchEvent(new Event('close'));
  });
  const fixture = TestBed.createComponent(ConfirmTestHost);
  fixture.detectChanges(); await fixture.whenStable(); fixture.detectChanges();
  return fixture;
}

export async function answerConfirm<T>(fixture: ComponentFixture<ConfirmTestHost>, action: Promise<T>, accept = true): Promise<T> {
  const root = fixture.nativeElement as HTMLElement;
  fixture.detectChanges(); await fixture.whenStable(); fixture.detectChanges();
  await vi.waitFor(() => expect(root.querySelector('dialog')?.open).toBe(true));
  const selector = accept ? '[data-confirm-accept]' : '[data-confirm-cancel]';
  root.querySelector<HTMLButtonElement>(selector)!.click();
  return action;
}
