import type { AbstractControl, ValidationErrors, ValidatorFn } from '@angular/forms';
import { z } from '@npc/shared';
import { ApiClientError } from '../api/api-client';

interface FormIssue { path: PropertyKey[]; message: string; }
export function zodValidator(schema: z.ZodType): ValidatorFn {
  return (control: AbstractControl): ValidationErrors | null => {
    const result = schema.safeParse(control.value, { jitless: true });
    return result.success ? null : { zod: result.error.issues.map(issue => ({ path: issue.path, message: issue.message })) };
  };
}
export function fieldError(form: AbstractControl, path = ''): string {
  const control = path ? form.get(path) : form;
  if (!control?.touched) return '';
  const server: unknown = control.errors?.['server'];
  if (typeof server === 'string') return server;
  const issues: unknown = form.errors?.['zod'];
  if (Array.isArray(issues)) {
    const issue = (issues as FormIssue[]).find(issue => issue.path.join('.') === path);
    if (issue) return issue.message;
  }
  const local: unknown = control.errors?.['zod'];
  if (Array.isArray(local)) return (local as FormIssue[])[0]?.message ?? '';
  return '';
}
export function mapValidationErrors(form: AbstractControl, error: unknown): void {
  if (!(error instanceof ApiClientError) || error.code !== 'validation' || !Array.isArray(error.details)) return;
  for (const issue of error.details) {
    if (!issue || typeof issue !== 'object' || Array.isArray(issue)) continue;
    const path = issue['path'];
    if (!Array.isArray(path) || !path.every(part => typeof part === 'string' || typeof part === 'number')) continue;
    const control = form.get(path.map(String));
    const message = typeof issue['message'] === 'string' ? issue['message'] : 'The server rejected this value.';
    control?.setErrors({ ...control.errors, server: message });
    control?.markAsTouched();
  }
}

export function punycodeDomain(value: string): string {
  const wildcard = value.startsWith('*.') ? '*.' : '';
  const host = value.slice(wildcard.length);
  if (!host || /[\s/:@?#%\\]/u.test(host)) return value;
  try { return wildcard + new URL(`http://${host}`).hostname; } catch { return value; }
}
export function punycodeUrl(value: string): string {
  const match = /^(https?:\/\/)([^/?#]+)(.*)$/.exec(value);
  if (!match) return value;
  const authority = match[2] ?? '';
  if (authority.startsWith('[') || authority.includes('@')) return value;
  const parts = authority.split(':');
  if (parts.length > 2) return value;
  const host = parts[0] ?? '';
  const asciiHost = /[^\x00-\x7f]/.test(host) || /[A-Z]/.test(host) ? punycodeDomain(host) : host;
  return `${match[1]}${asciiHost}${parts.length === 2 ? ':' + (parts[1] ?? '') : ''}${match[3]}`;
}
