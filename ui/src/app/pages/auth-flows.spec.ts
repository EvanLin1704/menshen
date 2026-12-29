import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { ActivatedRoute, convertToParamMap, provideRouter, Router } from '@angular/router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SetupComponent } from './setup/setup';
import { LoginComponent } from './login/login';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';

const password = 'a-valid-password';
afterEach(() => vi.unstubAllGlobals());
async function setup() {
  await TestBed.configureTestingModule({ imports: [SetupComponent], providers: [provideRouter([])] }).compileComponents();
  vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockResolvedValue(true);
  const fixture = TestBed.createComponent(SetupComponent); await fixture.whenStable(); return fixture;
}
async function login(next = '/audit') {
  await TestBed.configureTestingModule({ imports: [LoginComponent], providers: [provideRouter([]), { provide: ActivatedRoute, useValue: { snapshot: { queryParamMap: convertToParamMap({ next }) } } }] }).compileComponents();
  const navigate = vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockResolvedValue(true);
  const fixture = TestBed.createComponent(LoginComponent); await fixture.whenStable(); return { fixture, navigate };
}
describe('setup flow', () => {
  it('validates confirmation and submits only contract fields, then stores session', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValue(Response.json(sessionFixture)); vi.stubGlobal('fetch', fetchMock);
    const fixture = await setup(), page = fixture.componentInstance;
    page.form.setValue({ email: 'admin@example.test', name: 'Admin', password, confirmation: 'different-password' });
    await page.submit(); expect(fetchMock).not.toHaveBeenCalled(); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Passwords must match');
    page.form.controls.confirmation.setValue(password); await page.submit();
    expect(fetchMock.mock.calls[0]?.[0]).toBe('/api/v1/setup');
    expect(JSON.parse(fetchMock.mock.calls[0]?.[1]?.body as string) as unknown).toEqual({ email: 'admin@example.test', name: 'Admin', password, language: 'en' });
    expect(TestBed.inject(SessionStore).user()?.role).toBe('admin'); expect(page.form.controls.password.value).toBe('');
  });
  it('shows validation issues on fields and leaves the form usable', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ error: { code: 'validation', message: 'Invalid email', details: [{ path: ['email'], message: 'Email already in use' }] } }, { status: 400 })));
    const fixture = await setup(), page = fixture.componentInstance;
    page.form.setValue({ email: 'admin@example.test', name: 'Admin', password, confirmation: password });
    await page.submit(); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Email already in use'); expect(page.state.busy()).toBe(false);
  });
});
describe('login flow', () => {
  it('submits reactive native fields and redirects a full session to next', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(Response.json({ kind: 'session', session: sessionFixture })));
    const { fixture, navigate } = await login(); const root = fixture.nativeElement as HTMLElement;
    const input = (selector: string, value: string): void => {
      const control = root.querySelector<HTMLInputElement>(selector)!; control.value = value; control.dispatchEvent(new Event('input', { bubbles: true }));
    };
    input('#login-email', 'admin@example.test'); input('#login-password', password);
    await fixture.componentInstance.submit(); expect(navigate).toHaveBeenCalledWith('/audit');
    expect(fixture.componentInstance.form.controls.password.value).toBe('');
  });
  it.each([false, true])('finishes TOTP/recovery branch (recovery=%s) without retaining password', async recovery => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json({ kind: 'totp', challengeId: 'challenge-id' })).mockResolvedValueOnce(Response.json({ ...sessionFixture, totpEnabled: true }));
    vi.stubGlobal('fetch', fetchMock);
    const { fixture, navigate } = await login('//evil.test'), page = fixture.componentInstance;
    page.form.setValue({ email: 'admin@example.test', password }); await page.submit(); fixture.detectChanges();
    expect(page.challenge()).toBe('challenge-id'); expect(page.form.controls.password.value).toBe(''); expect(navigate).not.toHaveBeenCalled();
    if (recovery) page.toggleRecovery();
    if (recovery) page.factor.controls.recoveryCode.setValue('ABCD-2345'); else page.factor.controls.code.setValue('123456'); await page.verify();
    expect(JSON.parse(fetchMock.mock.calls[1]?.[1]?.body as string) as unknown).toEqual(recovery ? { challengeId: 'challenge-id', recoveryCode: 'ABCD-2345' } : { challengeId: 'challenge-id', code: '123456' });
    expect(navigate).toHaveBeenCalledWith('/dashboard'); expect(page.factor.controls.code.value).toBe('');
  });
  it('maps server recoveryCode validation back to the recovery field', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(Response.json({ kind: 'totp', challengeId: 'challenge' })).mockResolvedValueOnce(Response.json({ error: { code: 'validation', message: 'Invalid factor', details: [{ path: ['recoveryCode'], message: 'Recovery code rejected' }] } }, { status: 400 })));
    const { fixture } = await login(), page = fixture.componentInstance;
    page.form.setValue({ email: 'admin@example.test', password }); await page.submit(); page.toggleRecovery(); fixture.detectChanges();
    expect(page.factor.controls.recoveryCode.enabled).toBe(true);
    page.factor.controls.recoveryCode.setValue('ABCD-2345'); await page.verify(); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('#login-recovery-code-description')?.textContent).toBe('Recovery code rejected');
  });
  it('preserves challenge after a rejected factor and allows restart', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(Response.json({ kind: 'totp', challengeId: 'challenge' })).mockResolvedValueOnce(Response.json({ error: { code: 'unauthenticated', message: 'Invalid credentials' } }, { status: 401 })));
    const { fixture, navigate } = await login(), page = fixture.componentInstance;
    page.form.setValue({ email: 'admin@example.test', password }); await page.submit();
    page.factor.controls.code.setValue('123456'); await page.verify();
    expect(page.state.error()).toBe('Invalid credentials'); expect(navigate).not.toHaveBeenCalled(); expect(page.challenge()).toBe('challenge');
    page.restart(); expect(page.challenge()).toBeNull(); expect(page.factor.controls.code.value).toBe('');
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
