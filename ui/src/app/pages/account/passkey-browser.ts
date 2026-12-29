import { PasskeyLoginResponseSchema, PasskeyRegistrationResponseSchema } from '@npc/shared';
import type { PasskeyLoginOptions, PasskeyRegistrationOptions } from '@npc/shared';

export function passkeysSupported(): boolean {
  return globalThis.isSecureContext && typeof PublicKeyCredential !== 'undefined' && !!navigator.credentials;
}
function decode(value: string): ArrayBuffer {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
  return Uint8Array.from(atob(base64), c => c.charCodeAt(0)).buffer;
}
function encode(value: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(value))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function requestCredential(request: () => Promise<Credential | null>): Promise<Credential | null> {
  try { return await request(); }
  catch (error) {
    if (error instanceof DOMException && (error.name === 'NotAllowedError' || error.name === 'AbortError')) {
      throw new Error('Passkey request was cancelled or timed out. Try again or use your password.');
    }
    if (error instanceof DOMException && error.name === 'InvalidStateError') throw new Error('This authenticator already has a passkey for this account.');
    throw error;
  }
}
function credential(value: Credential | null): PublicKeyCredential {
  if (!(value instanceof PublicKeyCredential)) throw new Error('No passkey was returned. You can try again or sign in with your password.');
  return value;
}
function common(value: PublicKeyCredential) {
  return { id: value.id, rawId: encode(value.rawId), type: value.type, clientExtensionResults: value.getClientExtensionResults(),
    ...(value.authenticatorAttachment ? { authenticatorAttachment: value.authenticatorAttachment } : {}) };
}
export async function registerPasskey(options: PasskeyRegistrationOptions) {
  if (!passkeysSupported()) throw new Error('Passkeys require a supported browser and HTTPS (or localhost).');
  const json = options as unknown as Omit<PublicKeyCredentialCreationOptions, 'challenge' | 'user' | 'excludeCredentials'> & {
    challenge: string; user: Omit<PublicKeyCredentialUserEntity, 'id'> & { id: string };
    excludeCredentials?: (Omit<PublicKeyCredentialDescriptor, 'id'> & { id: string })[];
  };
  const value = credential(await requestCredential(() => navigator.credentials.create({ publicKey: { ...json, challenge: decode(json.challenge),
    user: { ...json.user, id: decode(json.user.id) },
    excludeCredentials: (json.excludeCredentials ?? []).map(item => ({ ...item, id: decode(item.id) })) } })));
  if (!(value.response instanceof AuthenticatorAttestationResponse)) throw new Error('Invalid passkey registration response.');
  return PasskeyRegistrationResponseSchema.parse({ ...common(value), response: {
    clientDataJSON: encode(value.response.clientDataJSON), attestationObject: encode(value.response.attestationObject),
    transports: value.response.getTransports(),
  } });
}
export async function authenticatePasskey(options: PasskeyLoginOptions) {
  if (!passkeysSupported()) throw new Error('Passkeys require a supported browser and HTTPS (or localhost).');
  const json = options as unknown as Omit<PublicKeyCredentialRequestOptions, 'challenge' | 'allowCredentials'> & {
    challenge: string; allowCredentials?: (Omit<PublicKeyCredentialDescriptor, 'id'> & { id: string })[];
  };
  const value = credential(await requestCredential(() => navigator.credentials.get({ publicKey: { ...json, challenge: decode(json.challenge),
    allowCredentials: (json.allowCredentials ?? []).map(item => ({ ...item, id: decode(item.id) })) } })));
  if (!(value.response instanceof AuthenticatorAssertionResponse)) throw new Error('Invalid passkey authentication response.');
  return PasskeyLoginResponseSchema.parse({ ...common(value), response: {
    clientDataJSON: encode(value.response.clientDataJSON), authenticatorData: encode(value.response.authenticatorData),
    signature: encode(value.response.signature), ...(value.response.userHandle ? { userHandle: encode(value.response.userHandle) } : {}),
  } });
}
