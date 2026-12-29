import { fieldLabel } from '../core/i18n/fields';
import { I18nService } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, ChangeDetectorRef, Component, effect, inject, input } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { FormArray, FormGroup } from '@angular/forms';
import type { AbstractControl } from '@angular/forms';
import { fieldError } from '../core/forms/zod-validator';

@Component({
  selector: 'app-form-errors', standalone: true,
  template: `@if (messages().length) { <ul role="alert">@for (message of messages(); track $index) { <li>{{ message }}</li> }</ul> }`,
  styles: `ul { color: var(--color-danger); padding-left: var(--space-5); overflow-wrap: anywhere; }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class FormErrorsComponent {
  readonly i18n = inject(I18nService);
  readonly form = input.required<AbstractControl>();
  constructor() {
    const detector = inject(ChangeDetectorRef);
    effect(cleanup => {
      const subscription = this.form().events.subscribe(() => detector.markForCheck());
      cleanup(() => subscription.unsubscribe());
    });
  }
  messages(): string[] {
    const root = this.form(), messages: string[] = [];
    const walk = (control: AbstractControl, path: string): void => {
      const issues: unknown = control.errors?.['zod'];
      const hasRootIssue = Array.isArray(issues) && issues.some((issue: unknown) => !!issue && typeof issue === 'object' && 'path' in issue && Array.isArray(issue.path) && issue.path.length === 0);
      const message = path || hasRootIssue || typeof control.errors?.['server'] === 'string' ? fieldError(root, path) : '';
      if (message) messages.push(this.i18n.t('{field}: {error}', { field: fieldLabel(path, this.i18n.language()), error: this.i18n.t(message) }));
      if (control instanceof FormGroup) Object.entries(control.controls).forEach(([key, child]: [string, AbstractControl]) => walk(child, path ? `${path}.${key}` : key));
      if (control instanceof FormArray) control.controls.forEach((child: AbstractControl, i: number) => walk(child, `${path}.${i}`));
    };
    walk(root, '');
    const issues: unknown = root.errors?.['zod'];
    if (root.touched && Array.isArray(issues)) {
      for (const issue of issues as { path: PropertyKey[]; message: string }[]) messages.push(this.i18n.t('{field}: {error}', { field: fieldLabel(issue.path.join('.'), this.i18n.language()), error: this.i18n.t(issue.message) }));
    }
    return [...new Set(messages)];
  }
}

export function watchForm(form: AbstractControl): void {
  const detector = inject(ChangeDetectorRef);
  form.events.pipe(takeUntilDestroyed()).subscribe(() => detector.markForCheck());
}
