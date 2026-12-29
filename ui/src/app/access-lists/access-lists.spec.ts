import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { accessFixture, mockFetch, render } from '../hosts/testing';
import { AccessListChanges } from './access-list-changes';
import { AccessListFormComponent } from './access-list-form';
import { AccessListListComponent } from './access-list-list';
import { accessListsRoutes } from './access-lists.routes';
import { answerConfirm, mountConfirm } from '../ui/confirm/confirm.testing';

afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
describe('access list page', () => {
  it('renders a mocked list, filters it, and shows delete guard messages', async () => {
    mockFetch((_path, init) => init?.method === 'DELETE' ? Response.json({ error: { code: 'conflict', message: 'Access list is referenced by proxy host 3.' } }, { status: 409 }) : undefined);
    const fixture = await render(AccessListListComponent); const root = fixture.nativeElement as HTMLElement;
    const row = root.querySelector('tbody tr')!;
    expect(row.textContent).toContain('Office access'); expect(row.querySelector('.chip')?.textContent).toContain('alice'); expect(row.textContent).toContain('1 allow · 0 deny'); expect(row.textContent).toContain('Allow 192.0.2.0/24');
    expect(root.querySelector('h1')?.textContent).toBe('Access lists'); expect(root.querySelector('thead')?.textContent).toContain('Owner');
    const confirmation = await mountConfirm(); await answerConfirm(confirmation, fixture.componentInstance.remove(accessFixture)); fixture.detectChanges(); expect(root.querySelector('.callout.danger')?.textContent).toContain('referenced by proxy host 3');
    fixture.componentInstance.table.filter('missing'); fixture.detectChanges(); expect(root.textContent).toContain('No access lists match the filter.');
    fixture.componentInstance.table.filter('192.0.2'); fixture.detectChanges(); expect(root.querySelector('tbody')?.textContent).toContain('Office access');
  });
  it('hides owner and mutations for viewers', async () => {
    mockFetch(); const fixture = await render(AccessListListComponent, '', undefined, 'viewer'); const root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).not.toContain('Owner'); expect(root.textContent).not.toContain('Add access list'); expect(root.textContent).toContain('Read only');
    expect(root.querySelector('tbody a')).toBeNull(); expect(root.querySelector('tbody button')).toBeNull();
  });
  it('takes saved lists from the editor modal without refetching', async () => {
    mockFetch(); const fixture = await render(AccessListListComponent); const page = fixture.componentInstance;
    TestBed.inject(AccessListChanges).saved({ ...accessFixture, id: 4, name: 'From the modal' }); fixture.detectChanges(); await fixture.whenStable();
    expect(page.table.items().map(item => item.name)).toEqual(['From the modal', 'Office access']);
  });
  it('opens create and edit as modals over the list', async () => {
    mockFetch();
    TestBed.configureTestingModule({ providers: [provideRouter([{ path: 'access-lists', children: accessListsRoutes }])] });
    TestBed.inject(SessionStore).set(sessionFixture);
    const harness = await RouterTestingHarness.create('/access-lists/new');
    expect(harness.routeNativeElement?.querySelector('h1')?.textContent).toBe('Access lists'); expect(harness.routeNativeElement?.querySelector('dialog h2')?.textContent).toBe('Add access list');
    await harness.navigateByUrl('/access-lists/1/edit'); await vi.waitFor(() => expect(harness.routeNativeElement?.querySelector('dialog p')?.textContent).toBe('Office access'));
    expect(harness.routeNativeElement?.querySelector('dialog h2')?.textContent).toBe('Edit access list');
    const tabs = [...harness.routeNativeElement!.querySelectorAll('[role=tab]')];
    expect(tabs.map(tab => tab.childNodes[0]?.textContent?.trim())).toEqual(['Details', 'Basic-auth users', 'Client addresses']);
    expect(tabs.map(tab => tab.querySelector('.count')?.textContent ?? '')).toEqual(['', '1', '1']);
  });
});
describe('access list editor modal', () => {
  it('keeps existing passwords omitted and clears changed passwords after save', async () => {
    const mock = mockFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: accessFixture, apply: { generationId: 5, status: 'applied' } }) : undefined);
    const fixture = await render(AccessListFormComponent, '', '1'); const page = fixture.componentInstance;
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    expect(page.form.valid).toBe(true); await page.save();
    const first = mock.mock.calls.find(([, init]) => init?.method === 'PATCH'); expect(JSON.parse(first![1]!.body as string)).toMatchObject({ auth: [{ username: 'alice' }] });
    expect((JSON.parse(first![1]!.body as string) as { auth: object[] }).auth[0]).not.toHaveProperty('password');
    expect(navigate).toHaveBeenCalledWith(['/access-lists']); expect(TestBed.inject(AccessListChanges).last()?.list.id).toBe(1);
    page.form.controls.auth.at(0).controls.password.setValue('new password 123'); await page.save(); expect(page.form.controls.auth.at(0).controls.password.value).toBe('');
    const root = fixture.nativeElement as HTMLElement; page.tab.set('users'); fixture.detectChanges();
    expect(root.querySelector<HTMLInputElement>('#auth-password-0')?.placeholder).toBe('Keep the stored password'); expect(root.querySelector<HTMLInputElement>('#auth-password-0')?.type).toBe('password');
    expect(root.querySelector<HTMLInputElement>('#auth-password-0')?.value).toBe(''); expect(root.textContent).toContain('nginx: applied');
  });
  it('requires passwords for new or renamed usernames and shares Username, Password and Cidr grammars', async () => {
    mockFetch(); const fixture = await render(AccessListFormComponent, '', '1'); const page = fixture.componentInstance;
    page.addUser(); const user = page.form.controls.auth.at(1); user.controls.username.setValue('bob'); expect(page.form.invalid).toBe(true);
    user.controls.password.setValue('long password 123'); expect(page.form.valid).toBe(true);
    user.controls.username.setValue('bad:username'); expect(page.form.invalid).toBe(true); user.controls.username.setValue('bob');
    user.controls.password.setValue('short'); expect(page.form.invalid).toBe(true); user.controls.password.setValue('x'.repeat(129)); expect(page.form.invalid).toBe(true); user.controls.password.setValue('long password 123');
    page.form.controls.auth.at(0).controls.username.setValue('renamed'); expect(page.form.invalid).toBe(true);
    page.form.controls.auth.at(0).controls.username.setValue('alice'); page.addClient(); const client = page.form.controls.clients.at(1);
    client.patchValue({ address: '2001:db8::/32', directive: 'deny' }); expect(page.form.valid).toBe(true);
    client.controls.address.setValue('10.0.0.1/033'); expect(page.form.invalid).toBe(true);
    client.controls.address.setValue('10.0.0.1/32'); user.controls.username.setValue('alice'); expect(page.form.invalid).toBe(true);
  });
  it('opens the first tab with an error on save and marks it', async () => {
    const mock = mockFetch(); const fixture = await render(AccessListFormComponent, '', '1'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    page.addUser(); page.form.controls.auth.at(1).controls.username.setValue('bob'); page.tab.set('clients'); await page.save(); fixture.detectChanges();
    expect(page.tab()).toBe('users'); expect(root.querySelector('#access-tab-users .dot-error')).toBeTruthy(); expect(root.querySelector('#access-panel-users')?.textContent).toContain('required for a new username');
    expect(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH')).toHaveLength(0);
  });
  it('adds, removes and reorders client rules, which are evaluated in order', async () => {
    mockFetch(); const fixture = await render(AccessListFormComponent, '', '1'); const page = fixture.componentInstance;
    page.addClient(); page.form.controls.clients.at(1).patchValue({ address: '10.0.0.0/8', directive: 'deny' });
    page.moveClient(1, -1); expect(page.form.controls.clients.getRawValue().map(client => client.address)).toEqual(['10.0.0.0/8', '192.0.2.0/24']);
    page.removeClient(0); expect(page.form.controls.clients.getRawValue()).toEqual([{ address: '192.0.2.0/24', directive: 'allow' }]); expect(page.form.dirty).toBe(true);
    page.removeUser(0); expect(page.form.controls.auth.length).toBe(0);
  });
  it('creates a list with both arrays, and maps server issues to a password control', async () => {
    const mock = mockFetch((_path, init) => init?.method === 'POST' ? Response.json({ error: { code: 'validation', message: 'Invalid new password', details: [{ path: ['auth', 0, 'password'], message: 'Password is required for this new username.' }] } }, { status: 400 }) : undefined);
    const fixture = await render(AccessListFormComponent); const page = fixture.componentInstance;
    page.form.controls.name.setValue('New list'); page.addUser(); page.form.controls.auth.at(0).setValue({ username: 'alice', password: 'password is long' });
    fixture.detectChanges(); await page.save(); fixture.detectChanges(); expect(page.errorFor(page.form, 'auth.0.password')).toContain('required for this new username');
    const body = JSON.parse(mock.mock.calls.find(([, init]) => init?.method === 'POST')![1]!.body as string) as { clients: unknown[] };
    expect(body.clients).toEqual([]); expect((fixture.nativeElement as HTMLElement).textContent).toContain('Invalid new password');
  });
  it('shows a read-only form to operators who do not own the list', async () => {
    mockFetch(path => path === '/access-lists/1' ? Response.json({ ...accessFixture, ownerUserId: 99 }) : undefined);
    const fixture = await render(AccessListFormComponent, '', '1', 'operator'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    expect(page.editable()).toBe(false); expect(page.form.disabled).toBe(true); expect(root.textContent).toContain('You can only edit access lists you own.');
    expect(root.querySelector<HTMLButtonElement>('button[type=submit]')?.disabled).toBe(true);
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
