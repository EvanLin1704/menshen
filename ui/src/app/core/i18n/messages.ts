import { sourceMessage } from './source-messages';
import type { Message, TranslationKey } from './i18n';

export const codeMessages = {
  unauthenticated: 'Authentication required', forbidden: 'Forbidden', validation: 'Validation failed',
  not_found: 'Not found', conflict: 'Conflict', rate_limited: 'Too many requests',
  nginx_rejected: 'nginx rejected the configuration', setup_required: 'Setup required', internal: 'Internal server error',
} as const satisfies Readonly<Record<string, TranslationKey>>;
export function apiErrorMessage(code: string, text: string): string {
  const key = Object.entries(codeMessages).find(([name]) => name === code)?.[1];
  return key && (!text || text === code) ? key : text;
}

export function knownMessage(text: string): Message | null {
  const http = /^HTTP ([1-5][0-9]{2}) from the source$/.exec(text);
  if (http) return { key: 'HTTP {status} from the source', params: { status: http[1] } };
  const size = /^(Too small|Too big): expected (string|number|array) to have (>=|<=)([0-9]+) (characters|items)$/.exec(text);
  if (size) return { key: size[1] === 'Too small' ? 'Provide at least {count} {unit}.' : 'Provide at most {count} {unit}.', params: { count: size[4], unit: { key: size[5] === 'characters' ? 'characters' : 'items', params: {} } } };
  const numeric = /^(Too small|Too big): expected number to be (>=|<=)([0-9]+)$/.exec(text);
  if (numeric) return { key: numeric[1] === 'Too small' ? 'Use a value of at least {count}.' : 'Use a value of at most {count}.', params: { count: numeric[3] } };
  const invalidType = /^Invalid input: expected (string|number|int|boolean|array|object), received (undefined|null|string|number|NaN|boolean|array|object)$/.test(text);
  if (invalidType) return { key: 'Enter a value of the required type.', params: {} };
  if (text.startsWith('Invalid option: expected one of ') && text.slice('Invalid option: expected one of '.length).split('|').every(option => /^"[^"\r\n]*"$/.test(option))) return { key: 'Choose a valid option.', params: {} };
  if (text.startsWith('Invalid string: must match pattern /')) return { key: 'Use the required format.', params: {} };
  return sourceMessage(text);
}
