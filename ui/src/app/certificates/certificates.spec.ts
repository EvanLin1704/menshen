import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { I18nService } from '../core/i18n/i18n';
import { CertificateListComponent } from './certificate-list';
import { CertificateDetailComponent } from './certificate-detail';
import { CertificateRequestComponent, defaultName, readPemFile } from './certificate-request';
import { CertificateChanges, expiry } from './certificate-model';
import { CertificateTransport } from './certificate-transport';
import { certificatesRoutes } from './certificates.routes';
import { DnsCredentialsComponent } from './dns-credentials';
import { certificateFixture, dnsFixture, keyFixture, mockFetch, pageOf, pemFixture, render, settingsFixture } from '../hosts/testing';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { ToastService } from '../ui/toast/toast.service';
import { answerConfirm, mountConfirm } from '../ui/confirm/confirm.testing';

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
const noAcme = { ...settingsFixture, acme: { ...settingsFixture.acme, email: null, tosAcceptedAt: null } };
const clientCa = { ...certificateFixture, id: 2, name: 'P-521 client CA', provider: 'custom', kind: 'client_ca', domainNames: [], keyType: null, challenge: null, dnsCredentialId: null } as const;
const button = (root: HTMLElement, text: string) => [...root.querySelectorAll('button, a')].find(element => element.textContent?.trim() === text) as HTMLButtonElement | undefined;
const lastToast = () => TestBed.inject(I18nService).t(TestBed.inject(ToastService).items().at(-1)?.message);

describe('certificate list', () => {
  it('shows type badges, key types, domain chips and filters by type', async () => {
    const many = { ...certificateFixture, id: 3, name: 'Many names', domainNames: ['a.example.test', 'b.example.test', 'c.example.test', 'd.example.test', 'e.example.test'] };
    mockFetch(path => path === '/certificates' ? Response.json(pageOf([certificateFixture, clientCa, many])) : undefined);
    const fixture = await render(CertificateListComponent); const root = fixture.nativeElement as HTMLElement;
    const rows = [...root.querySelectorAll('tbody tr')];
    expect(root.querySelector('thead')?.textContent).toContain('Type'); expect(root.querySelector('h1')?.textContent).toBe('Certificates');
    expect(rows[0]?.textContent).toContain('Let’s Encrypt · DNS'); expect(rows[0]?.textContent).toContain('ECDSA P-256');
    expect(rows[1]?.textContent).toContain('Client CA'); expect(rows[1]?.querySelector('.cell-main small')?.textContent).toBe('—');
    expect([...rows[2]!.querySelectorAll('.chip')].map(chip => chip.textContent?.trim())).toEqual(['a.example.test', 'b.example.test', 'c.example.test', '+2']);
    fixture.componentInstance.table.filter('Client CA'); fixture.detectChanges();
    expect(root.querySelector('tbody')?.textContent).toContain('P-521 client CA'); expect(root.querySelector('tbody')?.textContent).not.toContain('Example certificate');
    fixture.componentInstance.table.filter('nothing matches'); fixture.detectChanges(); expect(root.textContent).toContain('No certificates match the filter.');
  });
  it('renders status dots, expiry with days left and the ACME callout that links admins to Settings', async () => {
    mockFetch(path => path === '/settings' ? Response.json(noAcme) : undefined);
    const fixture = await render(CertificateListComponent); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('.status.success')?.textContent).toBe('Issued'); expect(root.textContent).toContain('days left'); expect(root.textContent).toContain('Jan 29, 2027');
    expect(root.querySelector('.callout.warning')?.textContent).toContain('email address and terms-of-service acceptance');
    expect(root.querySelector('.callout a[href="/settings"]')?.textContent).toContain('Configure ACME in Settings');
    expect(expiry({ ...certificateFixture, notAfter: '2026-11-08T00:00:00Z' }, Date.parse('2026-11-03T00:00:00Z'))).toMatchObject({ tone: 'danger' });
    expect(expiry({ ...certificateFixture, notAfter: '2026-11-23T00:00:00Z' }, Date.parse('2026-11-03T00:00:00Z'))).toMatchObject({ tone: 'warning' });
    expect(TestBed.inject(I18nService).t(expiry({ ...certificateFixture, notAfter: '2026-11-01T00:00:00Z' }, Date.parse('2026-11-03T00:00:00Z')).text)).toBe('Expired 2 days ago');
  });
  it('sends operators to an administrator instead of linking to the admin-only Settings page', async () => {
    mockFetch(path => path === '/settings' ? Response.json(noAcme) : undefined);
    const fixture = await render(CertificateListComponent, '', undefined, 'operator'); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('.callout.warning')?.textContent).toContain('Ask an administrator'); expect(root.querySelector('a[href="/settings"]')).toBeNull();
    expect(button(root, 'Add certificate')).toBeTruthy();
  });
  it('hides add, renew, delete and owner for viewers but keeps details and download', async () => {
    mockFetch(); const fixture = await render(CertificateListComponent, '', undefined, 'viewer'); const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).not.toContain('Add certificate'); expect(root.textContent).not.toContain('Owner');
    const actions = [...root.querySelectorAll('tbody td.actions [aria-label]')].map(element => element.getAttribute('aria-label'));
    expect(actions).toEqual(['Details for Example certificate', 'Download the public chain of Example certificate']);
    expect(button(root, 'DNS credentials')).toBeTruthy();
  });
  it('renews from the row, reports failed renewals and deletes only after confirmation', async () => {
    const mock = mockFetch((path, init) => path.endsWith('/renew') ? Response.json({ item: { ...certificateFixture, status: 'failed', lastError: 'Rate limited' }, apply: { generationId: null, status: 'unchanged' } }) : init?.method === 'DELETE' ? Response.json({ error: { code: 'conflict', message: 'Certificate is in use by a host.' } }, { status: 409 }) : undefined);
    const fixture = await render(CertificateListComponent); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    await page.renew(certificateFixture); fixture.detectChanges();
    expect(root.querySelector('.status.danger')?.textContent).toBe('Failed'); expect(lastToast()).toContain('Rate limited');
    const confirmation = await mountConfirm();
    await answerConfirm(confirmation, page.remove(certificateFixture), false); expect(mock.mock.calls.filter(([, init]) => init?.method === 'DELETE')).toHaveLength(0);
    await answerConfirm(confirmation, page.remove(certificateFixture)); fixture.detectChanges();
    expect(root.querySelector('.callout.danger')?.textContent).toContain('Certificate is in use by a host.'); expect(page.table.items()).toHaveLength(1);
  });
  it('takes saved and deleted certificates from the modals without refetching', async () => {
    mockFetch(); const fixture = await render(CertificateListComponent); const page = fixture.componentInstance; const changes = TestBed.inject(CertificateChanges);
    changes.saved({ ...certificateFixture, id: 9, name: 'From the modal' }); fixture.detectChanges(); await fixture.whenStable();
    expect(page.table.items().map(item => item.id)).toEqual([9, 1]);
    changes.removed(1); fixture.detectChanges(); await fixture.whenStable(); expect(page.table.items().map(item => item.id)).toEqual([9]);
  });
});

describe('certificate routes', () => {
  it('opens request and details as modals over the list and keeps /certificates/dns-credentials a page', async () => {
    mockFetch();
    TestBed.configureTestingModule({ providers: [provideRouter([{ path: 'certificates', children: certificatesRoutes }])] });
    TestBed.inject(SessionStore).set(sessionFixture);
    const harness = await RouterTestingHarness.create('/certificates/dns-credentials');
    expect(harness.routeNativeElement?.querySelector('h1')?.textContent).toBe('DNS credentials');
    await harness.navigateByUrl('/certificates/request'); await harness.fixture.whenStable();
    expect(harness.routeNativeElement?.querySelector('h1')?.textContent).toBe('Certificates'); expect(harness.routeNativeElement?.querySelector('dialog h2')?.textContent).toBe('Add certificate');
    await harness.navigateByUrl('/certificates/1'); await harness.fixture.whenStable(); await vi.waitFor(() => expect(harness.routeNativeElement?.querySelector('dialog h2')?.textContent).toBe('Example certificate'));
    expect(harness.routeNativeElement?.querySelector('tbody')?.textContent).toContain('Example certificate');
    await harness.navigateByUrl('/certificates/new'); expect(TestBed.inject(Router).url).toBe('/certificates/request');
  });
});

describe('certificate details modal', () => {
  it.each(['server', 'client_ca'] as const)('renders %s facts, key type and only shows server domains', async kind => {
    mockFetch(path => path === '/certificates/1' ? Response.json(kind === 'client_ca' ? { ...clientCa, id: 1 } : certificateFixture) : undefined);
    const fixture = await render(CertificateDetailComponent, '', '1'); const root = fixture.nativeElement as HTMLElement;
    const metadata = new Map([...root.querySelectorAll('dl dt')].map(dt => [dt.textContent, dt.nextElementSibling?.textContent]));
    expect(metadata.get('Type')).toBe(kind === 'client_ca' ? 'Client CA' : 'Let’s Encrypt · DNS');
    expect(metadata.get('Key type')).toBe(kind === 'client_ca' ? '—' : 'ECDSA P-256');
    expect(metadata.has('Domains')).toBe(kind === 'server'); expect(metadata.has('Next renewal check')).toBe(kind === 'server');
    if (kind === 'server') expect(metadata.get('Domains')).toContain('example.test');
    expect(root.querySelector('dialog h2')?.textContent).toBe(kind === 'client_ca' ? 'P-521 client CA' : 'Example certificate');
    expect(button(root, 'Renew certificate') === undefined).toBe(kind === 'client_ca'); expect(button(root, 'Download chain')).toBeTruthy();
  });
  it('shows the last error as a danger callout and hides renew and delete from viewers', async () => {
    mockFetch(path => path === '/certificates/1' ? Response.json({ ...certificateFixture, status: 'failed', lastError: '<b>DNS problem</b>' }) : undefined);
    const fixture = await render(CertificateDetailComponent, '', '1', 'viewer'); const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('.callout.danger')?.textContent).toContain('<b>DNS problem</b>'); expect(root.querySelector('.callout.danger b')).toBeNull();
    expect(button(root, 'Renew certificate')).toBeUndefined(); expect(button(root, 'Delete certificate')).toBeUndefined(); expect(root.querySelector('#rename-certificate')).toBeNull();
  });
  it('renames, renews with rollback feedback, and shows in-use deletion conflicts', async () => {
    mockFetch((path, init) => init?.method === 'PATCH' ? Response.json({ item: { ...certificateFixture, name: 'Renamed' }, apply: { generationId: null, status: 'unchanged' } }) : path.endsWith('/renew') ? Response.json({ item: certificateFixture, apply: { generationId: null, status: 'failed', nginxTestOutput: 'reload diagnostic', error: 'Reload refused' } }) : init?.method === 'DELETE' ? Response.json({ error: { code: 'conflict', message: 'Certificate is in use by a host.' } }, { status: 409 }) : undefined);
    const fixture = await render(CertificateDetailComponent, '', '1'); const page = fixture.componentInstance;
    page.form.controls.name.setValue('Renamed'); await page.rename(); expect(page.certificate()?.name).toBe('Renamed'); expect(TestBed.inject(CertificateChanges).last()?.certificate?.name).toBe('Renamed');
    await page.renew(); fixture.detectChanges(); expect((fixture.nativeElement as HTMLElement).querySelector('pre')?.textContent).toBe('reload diagnostic'); expect(page.elapsed()).toBeNull();
    const confirmation = await mountConfirm(); await answerConfirm(confirmation, page.remove()); expect(page.state.error()).toBe('Certificate is in use by a host.');
  });
  it('deletes after confirmation, hands the deletion to the list and closes', async () => {
    mockFetch((_path, init) => init?.method === 'DELETE' ? Response.json({ item: null, apply: { generationId: null, status: 'unchanged' } }) : undefined);
    const fixture = await render(CertificateDetailComponent, '', '1'); const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    const confirmation = await mountConfirm(); await answerConfirm(confirmation, fixture.componentInstance.remove());
    expect(TestBed.inject(CertificateChanges).last()).toMatchObject({ id: 1, certificate: null }); expect(lastToast()).toBe('Certificate Example certificate deleted.');
    expect(navigate).toHaveBeenCalledWith(['/certificates']);
  });
  it('downloads validated public PEM without a private key or JSON parsing', async () => {
    const mock = mockFetch(path => path.endsWith('/certificate.pem') ? new Response(pemFixture, { headers: { 'Content-Type': 'application/x-pem-file' } }) : undefined);
    await render(CertificateDetailComponent, '', '1'); const pem = await TestBed.inject(CertificateTransport).download(1);
    expect(pem).toBe(pemFixture); expect(pem).not.toContain('PRIVATE KEY');
    const call = mock.mock.calls.find(([path]) => typeof path === 'string' && path.endsWith('/certificate.pem'))!; expect(call[1]?.method).toBe('GET'); expect(new Headers(call[1]?.headers).has('X-CSRF-Token')).toBe(false);
  });
  it('clears expired sessions and redirects on the certificate transport', async () => {
    mockFetch((_path, init) => init?.method === 'POST' ? Response.json({ error: { code: 'unauthenticated', message: 'Sign in again' } }, { status: 401 }) : undefined);
    await render(CertificateDetailComponent, '', '1'); const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    await expect(TestBed.inject(CertificateTransport).renew(1)).rejects.toMatchObject({ code: 'unauthenticated' }); expect(TestBed.inject(SessionStore).user()).toBeNull(); expect(navigate).toHaveBeenCalled();
  });
});

describe('certificate request modal', () => {
  it.each([false, true])('uploads a client CA through the choice cards with optional chain (%s), without ACME setup or a private key', async withChain => {
    const ca = { ...clientCa, name: 'Client trust', id: 1 };
    const mock = mockFetch((path, init) => path === '/settings' ? Response.json(noAcme) : path === '/certificates' && init?.method === 'POST' ? Response.json({ item: ca, apply: { generationId: null, status: 'unchanged' } }) : undefined);
    const fixture = await render(CertificateRequestComponent); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    expect(root.querySelectorAll('input[type=radio][name=certificate-path]')).toHaveLength(4);
    const choice = root.querySelector<HTMLInputElement>('input[type=radio][value=client_ca]')!; choice.click(); fixture.detectChanges();
    button(root, 'Continue')!.click(); fixture.detectChanges();
    expect(page.path()).toBe('client_ca'); expect(page.step()).toBe(2); expect(page.acmeReady()).toBe(false); expect(root.textContent).toContain('CA certificate PEM');
    expect(root.querySelector('.callout.warning')).toBeNull();
    for (const selector of ['#private-key-pem', '#private-key-file', '#certificate-key-type', 'app-domain-input', '#dns-credential']) expect(root.querySelector(selector)).toBeNull();
    page.form.patchValue({ name: 'Client trust', certificatePem: pemFixture, chainPem: withChain ? pemFixture : '', privateKeyPem: keyFixture, domainNames: ['stale.example.test'], dnsCredentialId: 1, keyType: 'rsa4096' });
    expect(page.form.valid).toBe(true); fixture.detectChanges();
    const submit = button(root, 'Upload client CA')!; expect(submit.disabled).toBe(false);
    submit.click(); await fixture.whenStable(); fixture.detectChanges();
    const calls = mock.mock.calls.filter(([, init]) => init?.method === 'POST'); expect(calls).toHaveLength(1);
    expect(calls[0]?.[0]).toBe('/api/v1/certificates');
    expect(JSON.parse(calls[0]![1]!.body as string)).toEqual({ provider: 'custom', kind: 'client_ca', name: 'Client trust', certificatePem: pemFixture, ...(withChain ? { chainPem: pemFixture } : {}) });
    expect(new Headers(calls[0]![1]!.headers).get('X-CSRF-Token')).toBe(sessionFixture.csrfToken);
    expect(TestBed.inject(CertificateChanges).last()?.certificate?.keyType).toBeNull(); expect(lastToast()).toBe('Certificate Client trust is ready.');
    for (const control of [page.form.controls.certificatePem, page.form.controls.privateKeyPem, page.form.controls.chainPem]) expect(control.value).toBe('');
    expect(navigate).toHaveBeenCalledWith(['/certificates']);
  });
  it('validates certificate-only client CA PEMs and reads a local CA file', async () => {
    mockFetch(); const fixture = await render(CertificateRequestComponent); const page = fixture.componentInstance; page.choose('client_ca'); fixture.detectChanges();
    page.form.controls.name.setValue('CA');
    for (const pem of ['', 'not PEM', keyFixture, pemFixture + keyFixture, pemFixture.repeat(21)]) { page.form.patchValue({ certificatePem: pem, chainPem: '' }); expect(page.form.invalid).toBe(true); }
    const input = (fixture.nativeElement as HTMLElement).querySelector<HTMLInputElement>('#certificate-file')!;
    Object.defineProperty(input, 'files', { value: [new File([pemFixture], 'ca.pem')] });
    await page.readFile({ target: input } as unknown as Event, 'certificatePem'); expect(page.form.valid).toBe(true);
    for (const chain of ['not PEM', keyFixture, pemFixture + keyFixture]) { page.form.controls.chainPem.setValue(chain); expect(page.form.invalid).toBe(true); }
    page.form.controls.chainPem.setValue(pemFixture); expect(page.form.valid).toBe(true);
    page.clear('chainPem'); expect(page.form.controls.chainPem.value).toBe('');
  });
  it.each(['http-01', 'dns-01', 'custom'] as const)('validates the %s path with shared grammars', async path => {
    mockFetch(); const fixture = await render(CertificateRequestComponent); const page = fixture.componentInstance;
    page.choose(path); expect(page.form.invalid).toBe(true); page.form.controls.name.setValue('Certificate');
    if (path === 'custom') {
      page.form.patchValue({ certificatePem: 'not PEM', privateKeyPem: keyFixture }); expect(page.form.invalid).toBe(true);
      page.form.controls.certificatePem.setValue(pemFixture); expect(page.form.valid).toBe(true);
      page.form.controls.chainPem.setValue('bad chain'); expect(page.form.invalid).toBe(true); page.form.controls.chainPem.setValue('');
    } else {
      page.form.controls.domainNames.setValue(['*.com']); expect(page.form.invalid).toBe(true);
      page.form.controls.domainNames.setValue(['例子.測試']);
      if (path === 'dns-01') {
        expect(page.form.controls.dnsCredentialId.value).toBe(1); page.form.controls.dnsCredentialId.setValue(null); expect(page.form.invalid).toBe(true); page.form.controls.dnsCredentialId.setValue(1);
      }
      expect(page.form.valid).toBe(true); expect(page.schema.parse(page.form.getRawValue())).toMatchObject({ domainNames: ['xn--fsqu00a.xn--g6w251d'] });
      page.form.controls.domainNames.setValue(['*.example.test']); expect(page.form.valid).toBe(path === 'dns-01');
    }
  });
  it('names an ACME certificate after its first domain until a name is typed', async () => {
    mockFetch(); const fixture = await render(CertificateRequestComponent); const page = fixture.componentInstance; page.choose('dns-01');
    page.form.controls.domainNames.setValue(['example.test']); expect(page.form.controls.name.value).toBe('example.test');
    page.form.controls.domainNames.setValue(['example.test', '*.example.test']); expect(page.form.controls.name.value).toBe('example.test +1');
    page.form.controls.name.setValue('Mine'); page.form.controls.domainNames.setValue(['other.test']); expect(page.form.controls.name.value).toBe('Mine');
    expect(defaultName([`${'a'.repeat(63)}.${'b'.repeat(63)}.example.test`, 'x.test'])).toHaveLength(100);
  });
  it('blocks ACME without prerequisites and permits custom upload, clearing PEM after success', async () => {
    const mock = mockFetch((path, init) => path === '/settings' ? Response.json({ ...settingsFixture, acme: { ...settingsFixture.acme, email: null } }) : init?.method === 'POST' ? Response.json({ item: { ...certificateFixture, provider: 'custom', challenge: null, dnsCredentialId: null }, apply: { generationId: null, status: 'unchanged' } }) : undefined);
    const fixture = await render(CertificateRequestComponent); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    page.choose('http-01'); page.form.patchValue({ name: 'Example', domainNames: ['example.test'] }); fixture.detectChanges();
    expect(root.querySelector('.callout.warning')?.textContent).toContain('ACME requires an email address'); expect(button(root, 'Request certificate')?.disabled).toBe(true);
    await page.submit(); expect(mock.mock.calls.filter(([, init]) => init?.method === 'POST')).toHaveLength(0);
    page.choose('custom'); fixture.detectChanges(); expect(root.querySelector('.callout.warning')).toBeNull();
    page.form.patchValue({ certificatePem: pemFixture, privateKeyPem: keyFixture }); await page.submit(); fixture.detectChanges();
    expect(TestBed.inject(CertificateChanges).last()?.certificate?.provider).toBe('custom'); expect(page.form.controls.privateKeyPem.value).toBe('');
    expect(root.querySelector('textarea#private-key-pem')).toBeTruthy(); expect((root.querySelector<HTMLTextAreaElement>('#private-key-pem'))?.value).toBe('');
  });
  it('submits DNS-01 with CSRF and a long deadline, shows progress, omits DNS credentials for HTTP-01', async () => {
    let finish: (response: Response) => void = () => undefined;
    const mock = mockFetch(); const original = mock.getMockImplementation()!;
    mock.mockImplementation((input, init) => init?.method === 'POST' ? new Promise<Response>(resolve => { finish = resolve; }) : original(input, init));
    const timeout = vi.spyOn(AbortSignal, 'timeout');
    const fixture = await render(CertificateRequestComponent); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    page.choose('dns-01'); page.form.patchValue({ name: 'Example', domainNames: ['example.test'], dnsCredentialId: 1 });
    const pending = page.submit(); fixture.detectChanges();
    expect(root.querySelector('[role=status] .spinner')).toBeTruthy(); expect(root.textContent).toContain('Requesting the certificate… 0 s');
    finish(Response.json({ item: certificateFixture, apply: { generationId: null, status: 'unchanged' } })); await pending;
    const call = mock.mock.calls.find(([, init]) => init?.method === 'POST')!;
    expect(JSON.parse(call[1]!.body as string)).toMatchObject({ challenge: 'dns-01', dnsCredentialId: 1 }); expect(new Headers(call[1]!.headers).get('X-CSRF-Token')).toBe(sessionFixture.csrfToken); expect(call[1]?.credentials).toBe('same-origin'); expect(timeout).toHaveBeenCalledWith(610_000);
    expect(page.elapsed()).toBeNull();
    page.choose('http-01'); expect(page.schema.parse(page.form.getRawValue())).not.toHaveProperty('dnsCredentialId');
  });
  it('reads PEM using FileReader into the textareas and rejects oversized files', async () => {
    mockFetch(); const fixture = await render(CertificateRequestComponent); const page = fixture.componentInstance; page.choose('custom'); fixture.detectChanges();
    const input = (fixture.nativeElement as HTMLElement).querySelector<HTMLInputElement>('#certificate-file')!;
    Object.defineProperty(input, 'files', { value: [new File([pemFixture], 'certificate.pem', { type: 'application/x-pem-file' })] });
    await page.readFile({ target: input } as unknown as Event, 'certificatePem'); fixture.detectChanges();
    expect(page.form.controls.certificatePem.value).toBe(pemFixture); expect((fixture.nativeElement as HTMLElement).querySelector<HTMLTextAreaElement>('#certificate-pem')?.value).toBe(pemFixture);
    await expect(readPemFile(new File(['x'.repeat(65537)], 'large.pem'))).rejects.toThrow('64 KiB');
    expect(await readPemFile(new File([keyFixture], 'key.pem'))).toBe(keyFixture);
  });
  it('keeps the modal open with the CA error when issuance fails, offering the details', async () => {
    mockFetch((_path, init) => init?.method === 'POST' ? Response.json({ item: { ...certificateFixture, status: 'failed', lastError: 'ACME challenge rejected' }, apply: { generationId: null, status: 'unchanged' } }) : undefined);
    const fixture = await render(CertificateRequestComponent); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    page.choose('http-01'); page.form.patchValue({ name: 'Example', domainNames: ['example.test'] }); await page.submit(); fixture.detectChanges();
    expect(root.querySelector('.callout.danger')?.textContent).toContain('ACME challenge rejected'); expect(navigate).not.toHaveBeenCalled();
    expect(root.querySelector('a[href="/certificates/1"]')?.textContent).toContain('Open certificate details');
    expect(TestBed.inject(CertificateChanges).last()?.certificate?.status).toBe('failed');
  });
});

describe('DNS credentials', () => {
  it.each([true, false])('renders a mocked list and the credential test result as a callout (%s)', async success => {
    mockFetch(path => path.endsWith('/test') ? Response.json({ success, message: success ? 'Cloudflare token is active.' : 'Cloudflare rejected the token.' }) : undefined);
    const fixture = await render(DnsCredentialsComponent); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('table')?.textContent).toContain('Cloudflare zone'); expect(root.querySelector('h1')?.textContent).toBe('DNS credentials');
    await page.test(dnsFixture); fixture.detectChanges();
    const callout = root.querySelector(success ? '.callout.success' : '.callout.danger');
    expect(callout?.textContent).toContain(success ? 'Cloudflare token is active.' : 'Cloudflare rejected the token.'); expect(callout?.textContent).toContain('Token test for Cloudflare zone');
  });
  it('validates write-only tokens, creates metadata in a modal, clears the token and deletes with confirmation', async () => {
    const mock = mockFetch((_path, init) => init?.method === 'POST' ? Response.json({ ...dnsFixture, id: 2, name: 'New credential' }) : init?.method === 'DELETE' ? new Response(null, { status: 204 }) : undefined);
    const fixture = await render(DnsCredentialsComponent); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    button(root, 'Add DNS credential')!.click(); fixture.detectChanges(); expect(root.querySelector('dialog h2')?.textContent).toBe('Add DNS credential');
    expect(root.querySelector<HTMLInputElement>('#dns-token')?.type).toBe('password');
    page.form.patchValue({ name: 'New credential', apiToken: 'bad token' }); expect(page.form.invalid).toBe(true); page.form.controls.apiToken.setValue('cloudflare-secret'); expect(page.form.valid).toBe(true);
    await page.save(); fixture.detectChanges(); expect(page.form.controls.apiToken.value).toBe(''); expect(page.editor()).toBeNull(); expect(root.textContent).not.toContain('cloudflare-secret');
    expect(root.querySelector('tbody')?.textContent).toContain('New credential');
    const confirmation = await mountConfirm(); await answerConfirm(confirmation, page.remove(dnsFixture)); expect(page.table.items().map(item => item.id)).toEqual([2]);
    expect(mock.mock.calls.find(([, init]) => init?.method === 'DELETE')?.[1]?.body).toBeUndefined();
  });
  it('edits with PATCH, never pre-fills the stored token and asks for it again', async () => {
    const mock = mockFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ ...dnsFixture, name: 'Renamed zone' }) : undefined);
    const fixture = await render(DnsCredentialsComponent); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    root.querySelector<HTMLButtonElement>('button[aria-label="Edit Cloudflare zone"]')!.click(); fixture.detectChanges();
    expect(root.querySelector('dialog h2')?.textContent).toBe('Edit DNS credential'); expect(page.form.controls.name.value).toBe('Cloudflare zone');
    expect(page.form.controls.apiToken.value).toBe(''); expect(page.form.invalid).toBe(true); expect(root.textContent).toContain('Enter the token again');
    page.form.patchValue({ name: 'Renamed zone', apiToken: 'replacement-token' }); await page.save(); fixture.detectChanges();
    const call = mock.mock.calls.find(([, init]) => init?.method === 'PATCH')!; expect(call[0]).toBe('/api/v1/dns-credentials/1');
    expect(JSON.parse(call[1]!.body as string)).toEqual({ name: 'Renamed zone', provider: 'cloudflare', apiToken: 'replacement-token' });
    expect(page.table.items().map(item => item.name)).toEqual(['Renamed zone']); expect(page.form.controls.apiToken.value).toBe('');
  });
  it('hides mutations from viewers', async () => {
    mockFetch(); const fixture = await render(DnsCredentialsComponent, '', undefined, 'viewer'); const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain('Read only'); expect(button(root, 'Add DNS credential')).toBeUndefined(); expect(root.querySelector('button[aria-label^="Test"]')).toBeNull();
    fixture.componentInstance.openEditor(null); fixture.detectChanges(); expect(root.querySelector('dialog')).toBeNull();
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
