import { ApiErrorSchema, PasskeyLoginOptionsSchema } from '@npc/shared';
import { ApiClientError } from '../../core/api/api-client';

export async function factorPasskeyOptions(challengeId: string) {
  const response = await fetch('/api/v1/auth/passkeys/login/options', {
    method: 'POST', headers: { Accept: 'application/json', 'X-NPC-Login-Challenge': challengeId },
    credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.timeout(15000),
  });
  const value: unknown = await response.json();
  if (!response.ok) {
    const error = ApiErrorSchema.parse(value).error;
    throw new ApiClientError(error.code, error.message, response.status, error.details);
  }
  return PasskeyLoginOptionsSchema.parse(value);
}
