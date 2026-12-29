import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { ConfirmService } from './confirm';
import { ConfirmTestHost, mountConfirm } from './confirm.testing';

let fixture: Awaited<ReturnType<typeof mountConfirm>>;
beforeEach(async () => {
  localStorage.setItem('npc.language', 'en');
  await TestBed.configureTestingModule({ imports: [ConfirmTestHost] }).compileComponents();
  fixture = await mountConfirm();
});
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllGlobals(); });

describe('ConfirmService and app-confirm', () => {
  it('resolves true from the action button, defaults to danger, and restores trigger focus', async () => {
    const root = fixture.nativeElement as HTMLElement;
    const trigger = root.querySelector<HTMLButtonElement>('#confirm-test-trigger')!;
    trigger.focus(); trigger.click(); fixture.detectChanges();
    const pending = fixture.componentInstance.lastAsk!;
    await vi.waitFor(() => expect(root.querySelector('dialog')?.open).toBe(true));
    const dialog = root.querySelector<HTMLDialogElement>('dialog')!;
    const accept = dialog.querySelector<HTMLButtonElement>('[data-confirm-accept]')!;
    expect(dialog.textContent).toContain('Delete example.test?');
    expect(accept.textContent?.trim()).toBe('Delete host');
    expect(accept.getAttribute('data-variant')).toBe('danger');
    expect(document.activeElement).toBe(dialog.querySelector('[data-confirm-cancel]'));
    accept.click();
    await expect(pending).resolves.toBe(true);
    await vi.waitFor(() => expect(document.activeElement).toBe(trigger));
  });

  it('resolves false from Cancel and restores trigger focus', async () => {
    const root = fixture.nativeElement as HTMLElement;
    const trigger = root.querySelector<HTMLButtonElement>('#confirm-test-trigger')!;
    trigger.focus(); trigger.click(); fixture.detectChanges();
    const pending = fixture.componentInstance.lastAsk!;
    await vi.waitFor(() => expect(root.querySelector('dialog')?.open).toBe(true));
    root.querySelector<HTMLButtonElement>('[data-confirm-cancel]')!.click();
    await expect(pending).resolves.toBe(false);
    await vi.waitFor(() => expect(document.activeElement).toBe(trigger));
  });

  it('resolves false when Escape closes the native dialog', async () => {
    const root = fixture.nativeElement as HTMLElement;
    const trigger = root.querySelector<HTMLButtonElement>('#confirm-test-trigger')!;
    trigger.focus(); trigger.click(); fixture.detectChanges();
    const pending = fixture.componentInstance.lastAsk!;
    await vi.waitFor(() => expect(root.querySelector('dialog')?.open).toBe(true));
    const dialog = root.querySelector<HTMLDialogElement>('dialog')!;
    const escape = new Event('cancel', { cancelable: true });
    if (dialog.dispatchEvent(escape)) dialog.close();
    await expect(pending).resolves.toBe(false);
    await vi.waitFor(() => expect(document.activeElement).toBe(trigger));
  });

  it('declines a second request while one confirmation is active', async () => {
    const service = TestBed.inject(ConfirmService);
    const first = service.ask({ title: 'First', message: 'First request', confirmLabel: 'Confirm first' });
    await expect(service.ask({ title: 'Second', message: 'Second request', confirmLabel: 'Confirm second' })).resolves.toBe(false);
    fixture.detectChanges();
    const root = fixture.nativeElement as HTMLElement;
    await vi.waitFor(() => expect(root.querySelector('dialog')?.open).toBe(true));
    root.querySelector<HTMLButtonElement>('[data-confirm-cancel]')!.click();
    await expect(first).resolves.toBe(false);
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
