import type { Language, Message, TranslationKey } from '../core/i18n/i18n';
import { formatDate, message } from '../core/i18n/i18n';
import { Injectable, signal } from '@angular/core';
import type { Certificate } from '@npc/shared';
import type { IconName } from '../ui/icon/icon-names';

export function daysLeft(certificate: Certificate, now = Date.now()): number | null { return certificate.notAfter === null ? null : Math.ceil((Date.parse(certificate.notAfter) - now) / 86_400_000); }
export function statusTone(certificate: Certificate): 'success' | 'danger' | 'warning' { return certificate.status === 'issued' ? 'success' : certificate.status === 'pending' ? 'warning' : 'danger'; }
const statusLabels: Record<Certificate['status'], TranslationKey> = { issued: 'Issued', pending: 'Pending', failed: 'Failed', expired: 'Expired', revoked: 'Revoked' };
export function statusLabel(certificate: Certificate): TranslationKey { return statusLabels[certificate.status]; }

export function typeLabel(certificate: Certificate): TranslationKey {
  if (certificate.kind === 'client_ca') return 'Client CA';
  if (certificate.provider === 'custom') return 'Custom certificate';
  return certificate.challenge === 'dns-01' ? 'Let’s Encrypt · DNS' : 'Let’s Encrypt · HTTP';
}
export function typeIcon(certificate: Certificate): IconName { return certificate.kind === 'client_ca' ? 'file-key' : certificate.provider === 'custom' ? 'upload' : 'badge-check'; }
export function typeTone(certificate: Certificate): 'info' | 'neutral' { return certificate.provider === 'acme' ? 'info' : 'neutral'; }
const keyTypes: Readonly<Record<string, string>> = { ec256: 'ECDSA P-256', ec384: 'ECDSA P-384', rsa2048: 'RSA 2048', rsa4096: 'RSA 4096' };
export function keyTypeLabel(certificate: Certificate): string { return certificate.keyType === null ? '—' : keyTypes[certificate.keyType] ?? certificate.keyType; }

export function expiry(certificate: Certificate, now = Date.now()): { readonly text: Message | null; readonly tone: '' | 'warning' | 'danger' } {
  const days = daysLeft(certificate, now);
  if (days === null) return { text: null, tone: '' };
  const tone = days <= 7 ? 'danger' : days <= 30 ? 'warning' : '';
  if (days < 0) return { text: message('Expired {value1} days ago', { value1: -days }), tone };
  if (days === 0) return { text: message('Expires today'), tone };
  return { text: message('{value1} days left', { value1: days }), tone };
}
export function shortDate(value: string | null, language: Language): string | null { return formatDate(value, language, { dateStyle: 'medium' }); }
export function verbatim(value: string): Message { return message('{name}', { name: value }); }

export function savePem(pem: string, id: number): void {
  const url = URL.createObjectURL(new Blob([pem], { type: 'application/x-pem-file' }));
  const anchor = document.createElement('a'); anchor.href = url; anchor.download = `certificate-${id}.pem`;
  document.body.append(anchor); anchor.click(); anchor.remove(); setTimeout(() => URL.revokeObjectURL(url), 0);
}

@Injectable({ providedIn: 'root' })
export class CertificateChanges {
  readonly last = signal<{ readonly id: number; readonly certificate: Certificate | null; readonly at: number } | null>(null);
  saved(certificate: Certificate): void { this.last.set({ id: certificate.id, certificate, at: Date.now() }); }
  removed(id: number): void { this.last.set({ id, certificate: null, at: Date.now() }); }
}
