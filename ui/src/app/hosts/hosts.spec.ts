import { I18nService } from '../core/i18n/i18n';
import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { Router } from '@angular/router';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ToastService } from '../ui/toast/toast.service';
import { certificateCovers, HostFormComponent } from './host-form';
import { HostListComponent } from './host-list';
import { HostChanges } from './host-changes';
import { hostDefinition } from './host-model';
import { certificateFixture, deadFixture, mockFetch, pageOf, proxyFixture, redirectFixture, render, streamFixture } from './testing';
import { answerConfirm, mountConfirm } from '../ui/confirm/confirm.testing';

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
const kinds = ['proxy', 'redirection', '404', 'streams'] as const;
describe('host lists', () => {
  it.each(kinds)('renders the %s list from validated fetch data', async kind => {
    mockFetch(); const fixture = await render(HostListComponent, kind);
    const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('table')).toBeTruthy(); expect(root.textContent).toContain(kind === 'streams' ? '3306' : `${kind === 'redirection' ? 'redirect' : kind}.example.test`);
    expect(root.textContent).toContain('Enabled'); expect(root.textContent).toContain('Owner');
    fixture.componentInstance.table.filter('no match'); fixture.detectChanges(); expect(root.textContent).toContain('No hosts match the filter.');
  });
  it('loads all API pages for filtering and paginates locally', async () => {
    const items = Array.from({ length: 200 }, (_, i) => ({ ...proxyFixture, id: i + 1 }));
    const mock = mockFetch(path => path.includes('page=1') && path.startsWith('/proxy-hosts?') ? Response.json(pageOf(items, 1, 201)) : path.includes('page=2') && path.startsWith('/proxy-hosts?') ? Response.json(pageOf([{ ...proxyFixture, id: 201 }], 2, 201)) : undefined);
    const fixture = await render(HostListComponent); expect(fixture.componentInstance.table.items()).toHaveLength(201);
    fixture.componentInstance.table.page.set(5); expect(fixture.componentInstance.table.rows()).toHaveLength(1);
    expect(mock.mock.calls.some(([url]) => typeof url === 'string' && url.includes('page=2'))).toBe(true);
  });
  it.each(['applied', 'unchanged', 'failed', 'rolled_back'] as const)('announces %s and renders safe test output', async status => {
    mockFetch((path, init) => init?.method === 'POST' ? Response.json({ item: { ...proxyFixture, enabled: false }, apply: { generationId: 2, status, error: 'Test reason', nginxTestOutput: '<script>nginx diagnostic</script>' } }) : undefined);
    const fixture = await render(HostListComponent); await fixture.componentInstance.toggle(proxyFixture); fixture.detectChanges();
    const root = fixture.nativeElement as HTMLElement;
    if (status === 'failed' || status === 'rolled_back') { expect(root.textContent).toContain(`nginx: ${status.replace('_', ' ')}`); expect(root.querySelector('pre')?.textContent).toBe('<script>nginx diagnostic</script>'); }
    else expect(root.querySelector('pre')).toBeNull();
    expect(root.querySelector('script')).toBeNull();
    expect(TestBed.inject(I18nService).t(TestBed.inject(ToastService).items().at(-1)?.message)).toContain(status.replace('_', ' '));
  });
  it('requires delete confirmation and surfaces conflict verbatim', async () => {
    const mock = mockFetch((_path, init) => init?.method === 'DELETE' ? Response.json({ error: { code: 'conflict', message: 'Host is in use.' } }, { status: 409 }) : undefined);
    const fixture = await render(HostListComponent); const confirmation = await mountConfirm();
    await answerConfirm(confirmation, fixture.componentInstance.remove(proxyFixture), false);
    expect(mock.mock.calls.filter(([, init]) => init?.method === 'DELETE')).toHaveLength(0);
    await answerConfirm(confirmation, fixture.componentInstance.remove(proxyFixture)); fixture.detectChanges(); expect((fixture.nativeElement as HTMLElement).textContent).toContain('Host is in use.');
  });
  it('hides owner and mutations for viewers', async () => {
    mockFetch(); const fixture = await render(HostListComponent, 'proxy', undefined, 'viewer'); const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).not.toContain('Owner'); expect(root.textContent).not.toContain('Create host'); expect(root.textContent).toContain('Read only');
  });
});
describe('host forms and grammars', () => {
  it.each(kinds)('validates the %s form using its shared input schema', async kind => {
    mockFetch(); const fixture = await render(HostFormComponent, kind); const page = fixture.componentInstance;
    expect(page.form.invalid).toBe(true);
    page.form.patchValue({ domainNames: ['*.com'], forwardHost: 'bad;host', forwardDomainName: 'bad/path', forwardingHost: 'bad;host', incomingPort: 0 });
    expect(page.form.invalid).toBe(true);
    page.form.patchValue({ domainNames: ['例子.測試'], forwardHost: 'localhost', forwardDomainName: 'example.test', forwardingHost: '::1', incomingPort: 3306 });
    expect(page.form.valid).toBe(true);
    const result = page.schema.parse(page.form.getRawValue()) as { domainNames?: string[] };
    if (kind !== 'streams') expect(result.domainNames).toEqual(['xn--fsqu00a.xn--g6w251d']);
    page.form.patchValue({ forwardPort: 65536, forwardingPort: 65536 }); if (kind === 'proxy' || kind === 'streams') expect(page.form.invalid).toBe(true);
    if (kind === 'streams') { page.form.patchValue({ forwardingPort: 80, tcpForwarding: false, udpForwarding: false }); expect(page.form.invalid).toBe(true); }
  });
  it('converts chip entries with URL and rejects *.com without adding it', async () => {
    mockFetch(); const fixture = await render(HostFormComponent); const root = fixture.nativeElement as HTMLElement, input = root.querySelector<HTMLInputElement>('#domain-entry')!;
    input.value = '例子.測試'; Array.from(root.querySelectorAll('button')).find(button => button.textContent === 'Add domain')!.click(); fixture.detectChanges();
    expect(fixture.componentInstance.form.controls.domainNames.value).toEqual(['xn--fsqu00a.xn--g6w251d']);
    input.value = '*.com'; Array.from(root.querySelectorAll('button')).find(button => button.textContent === 'Add domain')!.click(); fixture.detectChanges();
    expect(fixture.componentInstance.form.controls.domainNames.value).toHaveLength(1); expect(root.querySelector('[role=alert]')?.textContent).toContain('two labels');
  });
  it('adds, removes and reorders locations while validating location grammar', async () => {
    mockFetch(); const fixture = await render(HostFormComponent); const page = fixture.componentInstance;
    page.addLocation(); page.addLocation(); const locations = page.form.controls.locations;
    locations.at(0).patchValue({ path: '/one', forwardHost: 'one' }); locations.at(1).patchValue({ path: '/two', forwardHost: 'two' });
    page.moveLocation(1, -1); expect(locations.at(0).controls.path.value).toBe('/two');
    locations.at(0).controls.path.setValue('/bad;path'); expect(locations.at(0).invalid).toBe(true);
    page.removeLocation(0); expect(locations.length).toBe(1); expect(locations.at(0).controls.path.value).toBe('/one');
  });
  it('selects issued SAN-covering certificates and warns after a domain change', async () => {
    mockFetch(); const fixture = await render(HostFormComponent); const page = fixture.componentInstance;
    page.form.controls.domainNames.setValue(['www.example.test']); page.form.controls.certificateId.setValue(1); fixture.detectChanges();
    expect(page.matchingCertificates()).toHaveLength(1); expect(page.certificateWarning()).toBe('');
    page.form.controls.domainNames.setValue(['nested.www.example.test']); fixture.detectChanges();
    expect(page.matchingCertificates()).toHaveLength(0); expect((fixture.nativeElement as HTMLElement).textContent).toContain('SANs do not cover');
    expect(certificateCovers(certificateFixture, ['*.example.test'])).toBe(true); expect(certificateCovers({ ...certificateFixture, domainNames: ['*.example.test'] }, ['example.test'])).toBe(false);
    page.certificates.set([{ ...certificateFixture, status: 'pending' }]); page.form.controls.domainNames.setValue(['www.example.test']); expect(page.matchingCertificates()).toHaveLength(0);
  });
  it.each(kinds)('edits %s with complete replacements and no storage keys', async kind => {
    const item = kind === 'proxy' ? proxyFixture : kind === 'redirection' ? redirectFixture : kind === '404' ? deadFixture : streamFixture;
    const mock = mockFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item, apply: { generationId: null, status: 'unchanged' } }) : undefined);
    const fixture = await render(HostFormComponent, kind, '1'); await fixture.componentInstance.save();
    const call = mock.mock.calls.find(([, init]) => init?.method === 'PATCH'); expect(call).toBeTruthy();
    const body: unknown = JSON.parse(call![1]!.body as string); expect(hostDefinition(kind).input.safeParse(body).success).toBe(true); expect(body).not.toHaveProperty('ownerUserId'); expect(body).not.toHaveProperty('id');
  });
  it('saves a new host, hands it to the list behind the modal and returns to the list', async () => {
    mockFetch((_path, init) => init?.method === 'POST' ? Response.json({ item: { ...proxyFixture, id: 7 }, apply: { generationId: 3, status: 'applied' } }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy'); const page = fixture.componentInstance;
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    page.form.patchValue({ ...proxyFixture, forwardAuthUrl: proxyFixture.forwardAuthUrl ?? '' }); await page.save();
    expect(page.id()).toBe(7); expect(TestBed.inject(HostChanges).last()?.host.id).toBe(7);
    expect(navigate).toHaveBeenCalledWith(['/hosts', 'proxy']);
  });
  it('keeps the editor open when nginx rejects the saved host', async () => {
    mockFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: proxyFixture, apply: { generationId: null, status: 'failed', error: 'Test failed', nginxTestOutput: 'bad directive' } }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1'); const page = fixture.componentInstance;
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    page.form.markAsDirty(); await page.save(); fixture.detectChanges();
    expect(navigate).not.toHaveBeenCalled(); expect((fixture.nativeElement as HTMLElement).querySelector('pre')?.textContent).toBe('bad directive');
  });
  it('maps nested validation issues and shows forbidden messages verbatim', async () => {
    const mock = mockFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ error: { code: 'validation', message: 'Invalid location', details: [{ path: ['locations', 0, 'forwardHost'], message: 'Destination rejected' }] } }, { status: 400 }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1'); const page = fixture.componentInstance; page.addLocation(); page.form.controls.locations.at(0).patchValue({ path: '/test', forwardHost: 'localhost' }); fixture.detectChanges(); await page.save(); fixture.detectChanges();
    expect(page.errorFor(page.form, 'locations.0.forwardHost')).toBe('Destination rejected'); expect((fixture.nativeElement as HTMLElement).textContent).toContain('Destination rejected');
    page.form.controls.locations.at(0).controls.forwardHost.setValue('upstream');
    mock.mockResolvedValueOnce(Response.json({ error: { code: 'forbidden', message: 'Only the owner may change this host.' } }, { status: 403 })); await page.save(); expect(page.state.error()).toBe('Only the owner may change this host.');
  });
  it('preserves nginx_rejected output and requires admin for existing snippets', async () => {
    mockFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ error: { code: 'nginx_rejected', message: 'Rejected', details: 'nginx: unknown directive' } }, { status: 422 }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1'); await fixture.componentInstance.save(); fixture.detectChanges(); expect((fixture.nativeElement as HTMLElement).textContent).toContain('nginx: unknown directive');
  });
  it('requires an admin for an existing nonempty snippet', async () => {
    mockFetch(path => path === '/proxy-hosts/1' ? Response.json({ ...proxyFixture, advancedConfig: 'add_header X-Test yes;' }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1', 'operator'); expect(fixture.componentInstance.adminRequired()).toBe(true); expect(fixture.componentInstance.form.disabled).toBe(true);
    expect((fixture.nativeElement as HTMLElement).querySelector('#advanced')).toBeNull();
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
