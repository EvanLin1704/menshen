import { signal } from '@angular/core';
import type { AbstractControl } from '@angular/forms';
import { mapValidationErrors } from './zod-validator';

export class ActionState {
  readonly busy = signal(false);
  readonly error = signal('');
  async run(action: () => Promise<void>, form?: AbstractControl): Promise<void> {
    if (this.busy()) return;
    this.error.set('');
    form?.markAllAsTouched();
    if (form?.invalid) return;
    this.busy.set(true);
    try { await action(); }
    catch (error) {
      if (form) mapValidationErrors(form, error);
      this.error.set(error instanceof Error ? error.message : 'The operation failed.');
    } finally { this.busy.set(false); }
  }
}
