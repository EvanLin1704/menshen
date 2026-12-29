import type { ChannelKind, Severity } from '@npc/shared';
import type { Translation, TranslationKey } from '../core/i18n/i18n';

export const thresholdHints: Record<Severity, TranslationKey> = { critical: 'Only critical events.', high: 'High and critical events.', medium: 'Medium severity and above.', low: 'Every event.' };
export function channelKindLabel(kind: ChannelKind): Translation { return kind === 'telegram' ? 'Telegram' : 'Email'; }
