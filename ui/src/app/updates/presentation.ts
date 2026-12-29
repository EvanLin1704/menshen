import { Pipe } from '@angular/core';
import type { PipeTransform } from '@angular/core';
import type { InventoryItem, Severity } from '@npc/shared';
import { formatDate } from '../core/i18n/i18n';
import type { Language } from '../core/i18n/i18n';

export function severityTone(severity: Severity): 'danger' | 'warning' | 'neutral' {
  return severity === 'critical' || severity === 'high' ? 'danger' : severity === 'medium' ? 'warning' : 'neutral';
}
export function statusClass(status: string): 'on' | 'off' | 'warning' | 'danger' {
  return status === 'ok' || status === 'not_modified' || status === 'sent' ? 'on' : status === 'failed' ? 'danger' : status === 'stale' || status === 'queued' ? 'warning' : 'off';
}
export function bySeverity<T>(record: Readonly<Record<Severity, T>>, severity: Severity): T {
  switch (severity) { case 'critical': return record.critical; case 'high': return record.high; case 'medium': return record.medium; case 'low': return record.low; }
}
export function openAdvisories(item: InventoryItem): number {
  return item.advisories.critical + item.advisories.high + item.advisories.medium + item.advisories.low;
}
export function utcDate(value: string): string | null {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toISOString();
}
export function localDate(value: string | null): string {
  if (!value) return '';
  const date = new Date(value);
  return new Date(date.getTime() - date.getTimezoneOffset() * 60_000).toISOString().slice(0, 16);
}
export function changedFields(before: object, after: object): Record<string, unknown> {
  const previous = new Map(Object.entries(before));
  return Object.fromEntries(Object.entries(after).filter(([key, value]) => JSON.stringify(previous.get(key)) !== JSON.stringify(value)));
}
@Pipe({ name: 'shortDate', standalone: true, pure: true })
export class ShortDatePipe implements PipeTransform {
  transform(value: string | null | undefined, language: Language): string | null { return formatDate(value, language, { dateStyle: 'medium', timeStyle: 'short' }); }
}
