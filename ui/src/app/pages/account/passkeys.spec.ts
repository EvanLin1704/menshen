import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import type { Passkey } from '@npc/shared';
import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, convertToParamMap, provideRouter, Router } from '@angular/router';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SessionStore } from '../../core/api/session.store';
import { ConfirmService } from '../../ui/confirm/confirm';
import { sessionFixture } from '../../core/api/test-fixtures';
import { AccountComponent } from './account';
import { authenticatePasskey, registerPasskey } from './passkey-browser';
import { LoginComponent } from '../login/login';

const bytes = () => new Uint8Array([1, 2, 3]).buffer;
class Attestation {
  clientDataJSON = bytes(); attestationObject = bytes();
  getTransports() { return ['internal']; }
}
class Assertion {
  clientDataJSON = bytes(); authenticatorData = bytes(); signature = bytes(); userHandle = bytes();
}
class BrowserCredential {
  id = 'AQID'; rawId = bytes(); type = 'public-key'; authenticatorAttachment = 'platform';
  constructor(readonly response: Attestation | Assertion) {}
  getClientExtensionResults() { return {}; }
}
const registrationOptions = { rp: { id: 'localhost', name: 'npc' }, user: { id: 'AQID', name: 'admin', displayName: 'Admin' },
  challenge: 'AQID', pubKeyCredParams: [{ type: 'public-key', alg: -7 }], excludeCredentials: [{ type: 'public-key', id: 'AQID' }] };
const loginOptions = { challenge: 'AQID', rpId: 'localhost', userVerification: 'required' };
const passkey: Passkey = { id: 1, name: 'Passkey', transports: ['internal'], createdAt: '2026-10-30T00:00:00Z', lastUsedAt: null };
const create = vi.fn(), get = vi.fn();
beforeEach(() => {
  create.mockReset().mockResolvedValue(new BrowserCredential(new Attestation()));
  get.mockReset().mockResolvedValue(new BrowserCredential(new Assertion()));
  vi.stubGlobal('isSecureContext', true); vi.stubGlobal('PublicKeyCredential', BrowserCredential);
  vi.stubGlobal('AuthenticatorAttestationResponse', Attestation); vi.stubGlobal('AuthenticatorAssertionResponse', Assertion);
  vi.stubGlobal('navigator', { credentials: { create, get }, userAgent: 'Mozilla/5.0' });
});
afterEach(() => { vi.unstubAllGlobals(); TestBed.resetTestingModule(); });

describe('native WebAuthn transport', () => {
  it('decodes creation options and serializes attestation with transports', async () => {
    const response = await registerPasskey(registrationOptions);
    const args: unknown = create.mock.calls[0]?.[0];
    expect(args).toMatchObject({ publicKey: { challenge: bytes(), user: { id: bytes() }, excludeCredentials: [{ id: bytes() }] } });
    expect(response).toMatchObject({ id: 'AQID', rawId: 'AQID', response: { clientDataJSON: 'AQID', attestationObject: 'AQID', transports: ['internal'] } });
  });
  it('uses discoverable credentials and serializes assertion/user handle', async () => {
    expect(await authenticatePasskey(loginOptions)).toMatchObject({ response: { authenticatorData: 'AQID', signature: 'AQID', userHandle: 'AQID' } });
    expect(get).toHaveBeenCalledWith({ publicKey: { ...loginOptions, challenge: bytes(), allowCredentials: [] } });
  });
  it('surfaces browser cancellation and unsupported contexts', async () => {
    create.mockRejectedValueOnce(new DOMException('Request cancelled', 'NotAllowedError'));
    await expect(registerPasskey(registrationOptions)).rejects.toThrow('cancelled');
    vi.stubGlobal('isSecureContext', false);
    await expect(authenticatePasskey(loginOptions)).rejects.toThrow('HTTPS'); expect(get).not.toHaveBeenCalled();
  });
});

describe('passkey account flow', () => {
  it('registers a named credential, lists, renames and deletes with shared response parsing and CSRF', async () => {
    let items: typeof passkey[] = [];
    const mock = vi.fn<typeof fetch>().mockImplementation((url, init) => {
      const path = typeof url === 'string' ? url : url instanceof URL ? url.href : url.url, method = init?.method;
      if (path.includes('/api-tokens')) return Promise.resolve(Response.json({ items: [], total: 0, page: 1, perPage: 50 }));
      if (method !== 'GET') expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe(sessionFixture.csrfToken);
      if (path.endsWith('/register/options')) return Promise.resolve(Response.json(registrationOptions));
      if (path.endsWith('/register/verify')) { items = [passkey]; return Promise.resolve(Response.json(passkey, { status: 201 })); }
      if (method === 'PATCH') {
        const data: unknown = JSON.parse(typeof init?.body === 'string' ? init.body : '{}'); items = [{ ...passkey, ...(data as { name: string }) }];
        return Promise.resolve(Response.json(items[0]));
      }
      if (method === 'DELETE') { items = []; return Promise.resolve(new Response(null, { status: 204 })); }
      return Promise.resolve(Response.json(items));
    });
    vi.stubGlobal('fetch', mock);
    await TestBed.configureTestingModule({ imports: [AccountComponent], providers: [provideRouter([])] }).compileComponents();
    TestBed.inject(SessionStore).set(sessionFixture);
    const fixture = TestBed.createComponent(AccountComponent); await fixture.whenStable(); const page = fixture.componentInstance;
    page.passkeyForm.setValue({ name: 'Laptop' }); await page.registerPasskey();
    expect(page.passkeys()[0]?.name).toBe('Laptop'); expect(page.passkeyState.error()).toBe('');
    page.editPasskey(page.passkeys()[0] ?? passkey); page.passkeyRename.setValue({ name: 'Renamed' }); await page.renamePasskey();
    expect(page.passkeys()[0]?.name).toBe('Renamed'); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Renamed');
    const ask = vi.spyOn(TestBed.inject(ConfirmService), 'ask').mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    await page.removePasskey(page.passkeys()[0] ?? passkey); expect(page.passkeys()).toHaveLength(1);
    await page.removePasskey(page.passkeys()[0] ?? passkey); expect(page.passkeys()).toEqual([]); expect(ask).toHaveBeenCalledTimes(2);
  });
  it('keeps a registered credential visible when its name save fails', async () => {
    let registered = false;
    vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockImplementation((url, init) => {
      const path = typeof url === 'string' ? url : url instanceof URL ? url.href : url.url;
      if (path.includes('/api-tokens')) return Promise.resolve(Response.json({ items: [], total: 0, page: 1, perPage: 50 }));
      if (path.endsWith('/register/options')) return Promise.resolve(Response.json(registrationOptions));
      if (path.endsWith('/register/verify')) { registered = true; return Promise.resolve(Response.json(passkey)); }
      if (init?.method === 'PATCH') return Promise.resolve(Response.json({ error: { code: 'conflict', message: 'Try again' } }, { status: 409 }));
      return Promise.resolve(Response.json(registered ? [passkey] : []));
    }));
    await TestBed.configureTestingModule({ imports: [AccountComponent], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(AccountComponent); await fixture.whenStable(); const page = fixture.componentInstance;
    page.passkeyForm.setValue({ name: 'Laptop' }); await page.registerPasskey();
    expect(page.passkeys()).toHaveLength(1); expect(page.passkeyState.error()).toContain('registered');
  });
});

describe('passkey login flow', () => {
  async function loginPage() {
    await TestBed.configureTestingModule({ imports: [LoginComponent], providers: [provideRouter([]),
      { provide: ActivatedRoute, useValue: { snapshot: { queryParamMap: convertToParamMap({ next: '/account' }) } } }] }).compileComponents();
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockResolvedValue(true);
    const fixture = TestBed.createComponent(LoginComponent); await fixture.whenStable(); return { fixture, navigate };
  }
  it('sets the full session and follows next after passwordless authentication', async () => {
    const mock = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(loginOptions)).mockResolvedValueOnce(Response.json(sessionFixture)); vi.stubGlobal('fetch', mock);
    const { fixture, navigate } = await loginPage(); await fixture.componentInstance.usePasskey();
    expect(TestBed.inject(SessionStore).user()?.id).toBe(sessionFixture.user.id); expect(navigate).toHaveBeenCalledWith('/account');
    expect(mock.mock.calls.map(c => c[0])).toEqual(['/api/v1/auth/passkeys/login/options', '/api/v1/auth/passkeys/login/verify']);
  });
  it('binds second-factor options to the existing password challenge', async () => {
    const mock = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(loginOptions)).mockResolvedValueOnce(Response.json(sessionFixture)); vi.stubGlobal('fetch', mock);
    const { fixture } = await loginPage(); fixture.componentInstance.challenge.set('password-challenge'); await fixture.componentInstance.usePasskey();
    expect(new Headers(mock.mock.calls[0]?.[1]?.headers).get('X-NPC-Login-Challenge')).toBe('password-challenge');
    expect(mock.mock.calls[0]?.[1]?.body).toBeUndefined(); expect(fixture.componentInstance.challenge()).toBeNull();
  });
  it('hides the passkey button when the browser is unsupported', async () => {
    vi.stubGlobal('isSecureContext', false);
    const { fixture } = await loginPage(); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).not.toContain('Use a passkey');
    expect((fixture.nativeElement as HTMLElement).querySelector('#login-password')).not.toBeNull();
  });
  it('retains password fallback after cancellation', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json(loginOptions))); get.mockRejectedValueOnce(new DOMException('Cancelled', 'NotAllowedError'));
    const { fixture } = await loginPage(); await fixture.componentInstance.usePasskey(); fixture.detectChanges();
    expect(fixture.componentInstance.state.error()).toContain('cancelled'); expect((fixture.nativeElement as HTMLElement).querySelector('#login-password')).not.toBeNull();
    expect(TestBed.inject(SessionStore).user()).toBeNull();
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
