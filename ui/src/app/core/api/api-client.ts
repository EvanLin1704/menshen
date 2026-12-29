import { apiErrorMessage } from '../i18n/messages';
import { Injectable, inject } from '@angular/core';
import { Router } from '@angular/router';
import { ApiErrorCode, ApiErrorSchema, z } from '@npc/shared';
import type { JsonValue } from '@npc/shared';
import { ToastService } from '../../ui/toast/toast.service';
import { SessionStore } from './session.store';

export class ApiClientError extends Error {
  constructor(readonly code: string, message: string, readonly status = 0, readonly details?: JsonValue) { super(apiErrorMessage(code, message)); this.name = 'ApiClientError'; }
}
export const NoContentSchema = z.undefined();
export interface RequestOptions { authRedirect?: boolean; timeoutMs?: number; silent?: boolean; background?: boolean; }

@Injectable({ providedIn: 'root' })
export class ApiClient {
  private readonly store = inject(SessionStore);
  private readonly router = inject(Router);
  private readonly toasts = inject(ToastService);

  get<T>(path: string, schema: z.ZodType<T>, options?: RequestOptions): Promise<T> { return this.request('GET', path, schema, undefined, options); }
  post<T>(path: string, schema: z.ZodType<T>, body?: unknown, options?: RequestOptions): Promise<T> { return this.request('POST', path, schema, body, options); }
  patch<T>(path: string, schema: z.ZodType<T>, body: unknown): Promise<T> { return this.request('PATCH', path, schema, body); }
  delete(path: string): Promise<undefined>;
  delete<T>(path: string, schema: z.ZodType<T>): Promise<T>;
  delete(path: string, schema: z.ZodType = NoContentSchema): Promise<unknown> { return this.request('DELETE', path, schema); }

  async request<T>(method: 'GET' | 'POST' | 'PATCH' | 'DELETE', path: string, schema: z.ZodType<T>, body?: unknown, options: RequestOptions = {}): Promise<T> {
    try {
      if (!path.startsWith('/') || path.startsWith('//') || path.includes('\\')) throw new ApiClientError('client_request', 'Invalid API path.');
      const timeoutMs = options.timeoutMs ?? 15_000;
      if (!Number.isInteger(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 600_000) throw new ApiClientError('client_request', 'Request timeout must be between 1,000 and 600,000 milliseconds.');
      const headers = new Headers({ Accept: 'application/json' });
      if (body !== undefined) headers.set('Content-Type', 'application/json');
      const csrf = this.store.csrfToken();
      if (method !== 'GET' && csrf) headers.set('X-CSRF-Token', csrf);
      const response = await fetch(`/api/v1${path}`, {
        method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs), ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      });
      let value: unknown;
      try { value = response.status === 204 ? undefined : await response.json(); }
      catch {
        if (response.status === 401) this.expired(options);
        throw new ApiClientError('invalid_response', 'The server returned an invalid JSON response.', response.status);
      }
      if (!response.ok) {
        const envelope = ApiErrorSchema.safeParse(value, { jitless: true });
        if (response.status === 401) this.expired(options);
        if (!envelope.success) throw new ApiClientError('invalid_response', 'The server returned an invalid error response.', response.status);
        const error = envelope.data.error;
        if (error.code === ApiErrorCode.SetupRequired && !options.background) {
          this.store.clear();
          void this.router.navigateByUrl('/setup');
        }
        throw new ApiClientError(error.code, error.message, response.status, error.details);
      }
      const parsed = schema.safeParse(value, { jitless: true });
      if (!parsed.success) throw new ApiClientError('schema_mismatch', 'The server response does not match the API contract.', response.status);
      return parsed.data;
    } catch (error) {
      const failure = error instanceof ApiClientError ? error : new ApiClientError('network', 'The request failed or timed out. The operation may still be running on the server; refresh before retrying.');
      if (!options.silent && !options.background && failure.code !== 'setup_required' && !(path === '/session' && failure.status === 401 && options.authRedirect === false)) this.toasts.show(failure.message);
      throw failure;
    }
  }

  private expired(options: RequestOptions): void {
    if (options.background) return;
    this.store.clear();
    if (options.authRedirect !== false) void this.router.navigate(['/login'], { queryParams: { next: safeNext(this.router.url) } });
  }
}

export function safeNext(value: string | null | undefined): string {
  if (!value || !value.startsWith('/') || value.startsWith('//') || /[\\\p{Cc}]/u.test(value)) return '/dashboard';
  const pathname = value.split(/[?#]/)[0];
  return pathname === '/login' || pathname === '/setup' ? '/dashboard' : value;
}
