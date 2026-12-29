import { Injectable, inject } from '@angular/core';
import { Router } from '@angular/router';
import { ApiErrorCode, ApiErrorSchema, CertificateDownloadSchema, CertificateMutationResponseSchema, z } from '@npc/shared';
import { ApiClientError, safeNext } from '../core/api/api-client';
import { SessionStore } from '../core/api/session.store';
import { ToastService } from '../ui/toast/toast.service';

@Injectable({ providedIn: 'root' })
export class CertificateTransport {
  private readonly session = inject(SessionStore); private readonly router = inject(Router); private readonly toasts = inject(ToastService);
  request(body: unknown) { return this.send('POST', '/certificates', CertificateMutationResponseSchema, body); }
  renew(id: number) { return this.send('POST', `/certificates/${id}/renew`, CertificateMutationResponseSchema); }
  download(id: number) { return this.send('GET', `/certificates/${id}/certificate.pem`, CertificateDownloadSchema); }
  private async send<T>(method: 'GET' | 'POST', path: string, schema: z.ZodType<T>, body?: unknown): Promise<T> {
    try {
      if (path !== '/certificates' && !/^\/certificates\/[1-9][0-9]*\/renew$/.test(path) && !/^\/certificates\/[1-9][0-9]*\/certificate\.pem$/.test(path)) throw new ApiClientError('client_request', 'Invalid certificate path.');
      const headers = new Headers({ Accept: method === 'GET' ? 'application/x-pem-file' : 'application/json' });
      if (body !== undefined) headers.set('Content-Type', 'application/json');
      const csrf = this.session.csrfToken(); if (method !== 'GET' && csrf) headers.set('X-CSRF-Token', csrf);
      const response = await fetch(`/api/v1${path}`, { method, headers, credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(method === 'GET' ? 15_000 : 610_000), ...(body === undefined ? {} : { body: JSON.stringify(body) }) });
      if (!response.ok) {
        if (response.status === 401) { this.session.clear(); void this.router.navigate(['/login'], { queryParams: { next: safeNext(this.router.url) } }); }
        const parsed = ApiErrorSchema.safeParse(await response.json(), { jitless: true });
        if (!parsed.success) throw new ApiClientError('invalid_response', 'The server returned an invalid error response.', response.status);
        const error = parsed.data.error;
        if (error.code === ApiErrorCode.SetupRequired) { this.session.clear(); void this.router.navigateByUrl('/setup'); }
        throw new ApiClientError(error.code, error.message, response.status, error.details);
      }
      const value: unknown = method === 'GET' ? await response.text() : await response.json();
      const parsed = schema.safeParse(value, { jitless: true });
      if (!parsed.success) throw new ApiClientError('schema_mismatch', 'The server response does not match the API contract.', response.status);
      return parsed.data;
    } catch (error) {
      const failure = error instanceof ApiClientError ? error : new ApiClientError('network', 'The certificate operation failed or timed out. Refresh the list before retrying an issuance.');
      this.toasts.show(failure.message); throw failure;
    }
  }
}
