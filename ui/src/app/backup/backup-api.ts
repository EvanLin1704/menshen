import { Injectable, inject } from '@angular/core';
import { ApiErrorSchema, BACKUP_MAX_BYTES, BackupCreateRequestSchema, BackupRestoreFieldsSchema, BackupRestoreResponseSchema, HealthzSchema } from '@npc/shared';
import type { BackupCreateRequest, BackupRestoreFields } from '@npc/shared';
import { ApiClientError } from '../core/api/api-client';
import { SessionStore } from '../core/api/session.store';

@Injectable({ providedIn: 'root' })
export class BackupApi {
  private readonly session = inject(SessionStore);
  private async post(path: '/backup' | '/backup/restore', body: BodyInit, json = false): Promise<Response> {
    const headers = new Headers();
    if (json) headers.set('Content-Type', 'application/json');
    const csrf = this.session.csrfToken(); if (csrf) headers.set('X-CSRF-Token', csrf);
    let response: Response;
    try { response = await fetch(`/api/v1${path}`, { method: 'POST', body, headers, credentials: 'same-origin',
      cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(190_000) }); }
    catch { throw new ApiClientError('network', 'The request failed or timed out. Refresh before retrying; a restore may already be restarting.'); }
    if (!response.ok) {
      let value: unknown; try { value = await response.json(); } catch { }
      const parsed = ApiErrorSchema.safeParse(value);
      if (parsed.success) throw new ApiClientError(parsed.data.error.code, parsed.data.error.message, response.status, parsed.data.error.details);
      throw new ApiClientError('invalid_response', 'The server returned an invalid error response.', response.status);
    }
    return response;
  }
  async create(input: BackupCreateRequest): Promise<{ blob: Blob; filename: string }> {
    const response = await this.post('/backup', JSON.stringify(BackupCreateRequestSchema.parse(input)), true);
    const match = /^attachment; filename="(npc-backup-[a-zA-Z0-9._-]+-\d{8}-\d{4}\.npcbak)"$/.exec(response.headers.get('Content-Disposition') ?? '');
    if (response.status !== 200 || response.headers.get('Content-Type') !== 'application/octet-stream' || !match?.[1] || !response.body) {
      throw new ApiClientError('invalid_response', 'The server returned an invalid backup download.');
    }
    const reader = response.body.getReader(), chunks: Uint8Array<ArrayBuffer>[] = []; let size = 0;
    try {
      for (;;) {
        const chunk = await reader.read(); if (chunk.done) break;
        size += chunk.value.length;
        if (size > BACKUP_MAX_BYTES) { await reader.cancel(); throw new ApiClientError('invalid_response', 'The backup exceeds 64 MiB.'); }
        chunks.push(new Uint8Array(chunk.value));
      }
    } finally { reader.releaseLock(); }
    if (!size) throw new ApiClientError('invalid_response', 'The backup download is empty.');
    return { blob: new Blob(chunks, { type: 'application/octet-stream' }), filename: match[1] };
  }
  async restore(file: File, input: BackupRestoreFields) {
    const fields = BackupRestoreFieldsSchema.parse(input);
    if (!file.size || file.size > BACKUP_MAX_BYTES) throw new ApiClientError('client_request', 'Choose a backup file of at most 64 MiB.');
    const form = new FormData(); form.set('file', file); form.set('currentPassword', fields.currentPassword); form.set('passphrase', fields.passphrase);
    const response = await this.post('/backup/restore', form);
    if (response.status !== 202) throw new ApiClientError('invalid_response', 'The server did not accept the restore.');
    const value: unknown = await response.json();
    const parsed = BackupRestoreResponseSchema.safeParse(value);
    if (!parsed.success) throw new ApiClientError('invalid_response', 'The server returned an invalid restore response.');
    return parsed.data;
  }
  async health(signal: AbortSignal) {
    const response = await fetch('/healthz', { credentials: 'same-origin', cache: 'no-store', redirect: 'error',
      signal: AbortSignal.any([signal, AbortSignal.timeout(5000)]) });
    if (!response.ok) throw new Error('Waiting for restart');
    const value: unknown = await response.json(); return HealthzSchema.parse(value);
  }
}

export function downloadBackup(blob: Blob, filename: string): void {
  const url = URL.createObjectURL(blob), link = document.createElement('a');
  link.href = url; link.download = filename; document.body.append(link);
  try { link.click(); } finally { link.remove(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
}
