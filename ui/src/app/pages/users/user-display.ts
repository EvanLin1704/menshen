import type { Role } from '@npc/shared';
import type { TranslationKey } from '../../core/i18n/i18n';

export function initials(name: string | null | undefined): string {
  const value = name?.trim() ?? '';
  const words = value.split(/\s+/).filter(Boolean);
  return (words.length > 1 ? (words[0]?.[0] ?? '') + (words[1]?.[0] ?? '') : [...value].slice(0, 2).join('')).toUpperCase() || '?';
}
export const roleLabels: Record<Role, TranslationKey> = { admin: 'Administrator', operator: 'Operator', viewer: 'Viewer' };
export const roleTones: Record<Role, 'warning' | 'info' | 'neutral'> = { admin: 'warning', operator: 'info', viewer: 'neutral' };
