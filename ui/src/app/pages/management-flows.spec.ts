import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { Settings } from '@npc/shared';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AccountComponent } from './account/account';
import { AuditComponent } from './audit/audit';
import { SettingsComponent } from './settings/settings';
import { UsersComponent } from './users/users';
import { SessionStore } from '../core/api/session.store';
import { ConfirmService } from '../ui/confirm/confirm';
import { sessionFixture, securitySettingsFixture, updatesSettingsFixture, notificationsSettingsFixture } from '../core/api/test-fixtures';

const settings: Settings = { mcp: { enabled: false }, logs: { enabled: true, retentionDays: 7, maxTotalMiB: 1024 }, general: { language: 'zh-TW' }, security: structuredClone(securitySettingsFixture), updates: structuredClone(updatesSettingsFixture), notifications: structuredClone(notificationsSettingsFixture), nginx: { defaultSite: { mode: 'close_444' }, publicHttpsPort: 443 }, acme: { email: null, directoryUrl: 'https://acme-v02.api.letsencrypt.org/directory', caBundlePath: null, profile: null, keyType: 'ec256', tosAcceptedAt: '2026-10-28T00:00:00Z' } };
const emptyPage = { items: [], page: 1, perPage: 50, total: 0 };
afterEach(() => vi.unstubAllGlobals());
describe('management flows', () => {
  it('normalizes settings URLs, preserves ToS acceptance time, and shows committed rollback output', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(settings)).mockResolvedValueOnce(Response.json({ item: settings, apply: { generationId: 2, status: 'rolled_back', error: 'Reload failed', nginxTestOutput: 'nginx test output' } }));
    vi.stubGlobal('fetch', fetchMock);
    await TestBed.configureTestingModule({ imports: [SettingsComponent], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(SettingsComponent); await fixture.whenStable();
    const page = fixture.componentInstance;
    page.form.controls.nginx.controls.defaultSite.setValue({ mode: 'redirect', redirectUrl: 'https://例子.測試/path' });
    await page.save(); fixture.detectChanges();
    const body = JSON.parse(fetchMock.mock.calls[1]?.[1]?.body as string) as Settings;
    expect(body.nginx.defaultSite).toEqual({ mode: 'redirect', redirectUrl: 'https://xn--fsqu00a.xn--g6w251d/path' });
    expect(body.acme.tosAcceptedAt).toBe(settings.acme.tosAcceptedAt);
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Reload failed');
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('nginx test output');
  });
  it('keeps recovery codes visible even if the subsequent session refresh fails', async () => {
    const codes = Array.from({ length: 10 }, (_, i) => `ABCD-AAA${String.fromCharCode(65 + i)}`);
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(Response.json(emptyPage)).mockResolvedValueOnce(Response.json([])).mockResolvedValueOnce(Response.json({ recoveryCodes: codes })).mockRejectedValueOnce(new TypeError('Offline')));
    await TestBed.configureTestingModule({ imports: [AccountComponent], providers: [provideRouter([])] }).compileComponents();
    TestBed.inject(SessionStore).set(sessionFixture);
    const fixture = TestBed.createComponent(AccountComponent); await fixture.whenStable();
    const page = fixture.componentInstance; page.confirm.controls.code.setValue('123456'); await page.confirmTotp(); fixture.detectChanges();
    expect(page.recoveryCodes()).toEqual(codes); expect(page.state.error()).toContain('failed or timed out');
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('ABCD-AAAJ');
  });
  it('creates a token with UTC expiry and independent scopes and removes it from the page after acknowledgment', async () => {
    const token = 'npc_' + 'A'.repeat(40);
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(emptyPage)).mockResolvedValueOnce(Response.json([])).mockResolvedValueOnce(Response.json({ id: 1, name: 'Automation', prefix: token.slice(0, 12), scopes: ['write'], expiresAt: new Date(Date.now() + 86_400_000).toISOString(), lastUsedAt: null, createdAt: '2026-10-29T00:00:00Z', token })).mockResolvedValueOnce(Response.json(emptyPage));
    vi.stubGlobal('fetch', fetchMock);
    await TestBed.configureTestingModule({ imports: [AccountComponent], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(AccountComponent); await fixture.whenStable(); const page = fixture.componentInstance;
    const expiry = new Date(Date.now() + 86_400_000).toISOString().slice(0, 16);
    page.tokenForm.setValue({ name: 'Automation', expiresAt: expiry, scopes: ['write'] }); await page.createToken(); fixture.detectChanges();
    const body = JSON.parse(fetchMock.mock.calls[2]?.[1]?.body as string) as { scopes: string[]; expiresAt: string };
    expect(body.scopes).toEqual(['write']); expect(body.expiresAt).toMatch(/Z$/); expect(page.token()).toBe(token);
    const buttons = (fixture.nativeElement as HTMLElement).querySelectorAll<HTMLButtonElement>('button');
    Array.from(buttons).find(button => button.textContent?.trim() === 'I saved it')?.click(); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).not.toContain(token);
  });
  it('edits users without sending a disabled password control and surfaces last-admin conflicts', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json({ ...emptyPage, items: [sessionFixture.user], total: 1 })).mockResolvedValueOnce(Response.json({ error: { code: 'conflict', message: 'The last enabled administrator cannot be demoted.' } }, { status: 409 }));
    vi.stubGlobal('fetch', fetchMock);
    await TestBed.configureTestingModule({ imports: [UsersComponent], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(UsersComponent); await fixture.whenStable(); const page = fixture.componentInstance;
    vi.spyOn(page.editor(), 'show').mockImplementation(() => undefined);
    page.edit(sessionFixture.user); page.form.controls.role.setValue('viewer'); await page.save();
    expect(JSON.parse(fetchMock.mock.calls[1]?.[1]?.body as string) as unknown).toEqual({ email: sessionFixture.user.email, name: sessionFixture.user.name, role: 'viewer', isDisabled: false });
    expect(page.state.error()).toContain('last enabled administrator'); expect(page.form.controls.password.disabled).toBe(true);
  });
  it('creates users from the modal with an initial password, toggles sign-in and deletes only after confirmation', async () => {
    const created = { ...sessionFixture.user, id: 2, email: 'new@example.test', name: 'New user', role: 'operator' as const };
    const fetchMock = vi.fn<typeof fetch>().mockImplementation((_path, init) => Promise.resolve(
      init?.method === 'POST' ? Response.json(created, { status: 201 }) : init?.method === 'PATCH' ? Response.json({ ...created, isDisabled: true })
        : init?.method === 'DELETE' ? new Response(null, { status: 204 }) : Response.json({ ...emptyPage, items: [sessionFixture.user, created], total: 2 })));
    vi.stubGlobal('fetch', fetchMock);
    await TestBed.configureTestingModule({ imports: [UsersComponent], providers: [provideRouter([])] }).compileComponents();
    TestBed.inject(SessionStore).set(sessionFixture);
    const fixture = TestBed.createComponent(UsersComponent); await fixture.whenStable(); const page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    fixture.detectChanges(); expect(root.querySelector('tbody')?.textContent).toContain('You');
    page.edit(null); fixture.detectChanges();
    expect(root.querySelector('dialog[aria-labelledby="user-editor-title"]')?.hasAttribute('open')).toBe(true); expect(root.querySelector('#user-password')).not.toBeNull();
    page.form.patchValue({ email: created.email, name: created.name, password: 'long enough password', role: 'operator' }); await page.save();
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST')!;
    expect(JSON.parse(post[1]?.body as string)).toEqual({ email: created.email, name: created.name, password: 'long enough password', role: 'operator', isDisabled: false });
    expect(page.form.controls.password.value).toBe(''); fixture.detectChanges();
    expect(root.querySelector('dialog[aria-labelledby="user-editor-title"]')?.hasAttribute('open')).toBe(false);
    await page.toggleDisabled(created);
    expect(JSON.parse(fetchMock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1]?.body as string)).toEqual({ isDisabled: true });
    const ask = vi.spyOn(TestBed.inject(ConfirmService), 'ask').mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    await page.remove(created); expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false);
    await page.remove(created); expect(fetchMock.mock.calls.find(([, init]) => init?.method === 'DELETE')?.[0]).toBe('/api/v1/users/2'); expect(ask).toHaveBeenCalledTimes(2);
  });
  it('asks before a shown token or unsaved recovery codes are closed, and does not ask once they are copied', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(Response.json(emptyPage)).mockResolvedValueOnce(Response.json([])));
    await TestBed.configureTestingModule({ imports: [AccountComponent], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(AccountComponent); await fixture.whenStable(); const page = fixture.componentInstance;
    const ask = vi.spyOn(TestBed.inject(ConfirmService), 'ask').mockResolvedValue(false);
    expect(await page.closeToken()).toBe(true);
    page.token.set('npc_' + 'B'.repeat(40)); expect(await page.closeToken()).toBe(false); expect(ask).toHaveBeenCalledTimes(1);
    page.tokenCopied.set(true); expect(await page.closeToken()).toBe(true);
    page.recoveryCodes.set(['ABCD-EFGH']); expect(await page.closeTotp()).toBe(false);
    page.codesCopied.set(true); expect(await page.closeTotp()).toBe(true); expect(ask).toHaveBeenCalledTimes(2);
    page.tokenClosed(); page.totpClosed(); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).textContent).not.toContain('BBBB'); expect((fixture.nativeElement as HTMLElement).textContent).not.toContain('ABCD-EFGH');
  });
  it('offers turning two-step verification off in its own modal when it is on', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValueOnce(Response.json(emptyPage)).mockResolvedValueOnce(Response.json([])));
    await TestBed.configureTestingModule({ imports: [AccountComponent], providers: [provideRouter([])] }).compileComponents();
    TestBed.inject(SessionStore).set({ ...sessionFixture, totpEnabled: true });
    const fixture = TestBed.createComponent(AccountComponent); await fixture.whenStable(); fixture.detectChanges();
    const root = fixture.nativeElement as HTMLElement, dialog = () => root.querySelector('dialog[aria-labelledby="totp-disable-dialog-title"]')!;
    expect([...root.querySelectorAll('button')].some(button => !button.closest('dialog') && button.textContent?.includes('Set up authenticator'))).toBe(false);
    const off = [...root.querySelectorAll<HTMLButtonElement>('button')].find(button => !button.closest('dialog') && button.textContent?.trim() === 'Turn off')!;
    expect(dialog().hasAttribute('open')).toBe(false); off.click(); fixture.detectChanges();
    expect(dialog().hasAttribute('open')).toBe(true); expect(dialog().querySelector('#account-disable-password')).not.toBeNull();
  });
  it('picks the default site from choice cards, discards unsaved edits and switches ACME directory presets', async () => {
    vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockResolvedValueOnce(Response.json(settings)));
    await TestBed.configureTestingModule({ imports: [SettingsComponent], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(SettingsComponent); await fixture.whenStable(); fixture.detectChanges();
    const page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    const save = root.querySelector<HTMLButtonElement>('button[form=settings-form]')!; expect(save.disabled).toBe(true);
    root.querySelectorAll<HTMLInputElement>('.modes .choice input')[3]!.click(); fixture.detectChanges();
    expect(page.form.controls.nginx.controls.defaultSite.controls.mode.value).toBe('redirect'); expect(root.querySelector('#redirect-url')).not.toBeNull(); expect(save.disabled).toBe(false);
    expect(page.directory()).toBe('production'); page.chooseDirectory('staging');
    expect(page.form.controls.acme.controls.directoryUrl.value).toBe('https://acme-staging-v02.api.letsencrypt.org/directory');
    page.chooseDirectory('custom'); expect(page.directory()).toBe('custom');
    page.discard(); fixture.detectChanges();
    expect(page.form.controls.nginx.controls.defaultSite.controls.mode.value).toBe('close_444'); expect(page.directory()).toBe('production'); expect(save.disabled).toBe(true);
  });
  it('opens an audit entry in a detail modal and renders its diff only while it is open', async () => {
    const entry = { id: 5, ts: '2026-11-02T00:00:00Z', actorType: 'api_token', actorId: 3, actorLabel: 'deploy-token', action: 'user.update', objectType: 'user', objectId: 2, summary: 'User updated', diff: { after: { role: 'viewer' }, passwordHash: '[redacted]' }, ip: '192.0.2.8', requestId: 'req-1' };
    vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockImplementation(() => Promise.resolve(Response.json({ ...emptyPage, items: [entry], total: 1 }))));
    await TestBed.configureTestingModule({ imports: [AuditComponent], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(AuditComponent); await fixture.whenStable(); fixture.detectChanges();
    const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('tbody')?.textContent).toContain('API token'); expect(root.querySelector('pre')).toBeNull();
    root.querySelector<HTMLTableRowElement>('tbody tr')!.click(); await fixture.whenStable(); fixture.detectChanges();
    const dialog = root.querySelector('dialog[aria-labelledby="audit-detail-title"]')!;
    expect(dialog.hasAttribute('open')).toBe(true); expect(dialog.textContent).toContain('Audit entry #5'); expect(dialog.textContent).toContain('req-1');
    expect(dialog.querySelector('pre')?.textContent).toContain('[redacted]'); expect(dialog.querySelector('script')).toBeNull();
    fixture.componentInstance.detail().close(); fixture.detectChanges(); expect(root.querySelector('pre')).toBeNull();
  });
  it('applies exact audit filters with local dates converted to UTC and retains them during pagination', async () => {
    const fetchMock = vi.fn<typeof fetch>().mockImplementation(() => Promise.resolve(Response.json(emptyPage))); vi.stubGlobal('fetch', fetchMock);
    await TestBed.configureTestingModule({ imports: [AuditComponent], providers: [provideRouter([])] }).compileComponents();
    const fixture = TestBed.createComponent(AuditComponent); await fixture.whenStable(); const page = fixture.componentInstance;
    page.form.setValue({ actor: 'admin@example.test', action: 'users.update', objectType: 'user', from: '2026-10-28T12:00', to: '2026-10-29T12:00' }); await page.filter(); await page.load(2);
    const path = fetchMock.mock.calls[2]?.[0] as string, url = new URL(path, 'http://npc.test');
    expect(url.searchParams.get('actor')).toBe('admin@example.test'); expect(url.searchParams.get('page')).toBe('2');
    expect(url.searchParams.get('from')).toBe(new Date('2026-10-28T12:00').toISOString());
    page.form.controls.to.setValue('2026-10-27T12:00'); expect(page.form.invalid).toBe(true);
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
