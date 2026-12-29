import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { TestBed } from '@angular/core/testing';
import { provideRouter, Router } from '@angular/router';
import { BACKUP_MAX_BYTES } from '@npc/shared';
import { afterEach, expect, it, vi } from 'vitest';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { ConfirmService } from '../ui/confirm/confirm';
import { answerConfirm, ConfirmTestHost, mountConfirm } from '../ui/confirm/confirm.testing';
import { settingsRoutes } from '../pages/settings/settings.routes';
import { navigationFor } from '../shell/navigation';
import { BackupComponent } from './backup';
import { BackupApi } from './backup-api';

const fields = { currentPassword: 'current password', passphrase: 'a private backup passphrase' };
const accepted = { status: 'restarting', backupCreatedAt: '2026-11-02T12:34:00.000Z', appVersion: '0.1.1' };
const filename = 'npc-backup-test-20261102-1234.npcbak';
async function render(role: 'admin' | 'operator' | 'viewer' = 'admin') {
  await TestBed.configureTestingModule({ imports: [BackupComponent, ConfirmTestHost], providers: [provideRouter([])] }).compileComponents();
  TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
  const fixture = TestBed.createComponent(BackupComponent); fixture.detectChanges(); await fixture.whenStable();
  return fixture;
}
const pathOf = (input: unknown) => input instanceof Request ? input.url : input instanceof URL ? input.href : String(input);
const mutations = (fetcher: { mock: { calls: Parameters<typeof fetch>[] } }) => fetcher.mock.calls.filter(([path]) => !pathOf(path).startsWith('/api/v1/audit'));
const history = { items: [{ id: 9, ts: '2026-11-01T08:00:00Z', actorType: 'user', actorId: 1, actorLabel: 'admin@example.test', action: 'backup.create', objectType: 'backup', objectId: null, summary: 'Encrypted backup downloaded', diff: null, ip: '192.0.2.4', requestId: null }], page: 1, perPage: 10, total: 1 };
function select(page: BackupComponent, file = new File(['encrypted'], 'backup.npcbak')): void {
  page.chooseFile({ target: { files: [file] } } as unknown as Event);
}
afterEach(() => { vi.useRealTimers(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it('renders labelled password fields, the key warning and an admin-only Settings route/nav', async () => {
  const fixture = await render(), root = fixture.nativeElement as HTMLElement;
  expect(root.textContent).toContain('private keys and the master key');
  expect(root.querySelectorAll('input[type=password]')).toHaveLength(5);
  expect(root.querySelectorAll('label[for]')).toHaveLength(6);
  expect(settingsRoutes.some(route => route.path === 'backup')).toBe(true);
  expect(navigationFor('admin').some(entry => entry.path === '/settings/backup')).toBe(true);
  for (const role of ['viewer', 'operator'] as const) expect(navigationFor(role).some(entry => entry.path === '/settings/backup')).toBe(false);
});
it.each(['viewer', 'operator'] as const)('refuses page mutations as %s', async role => {
  const fetcher = vi.fn(); vi.stubGlobal('fetch', fetcher);
  const fixture = await render(role), page = fixture.componentInstance;
  page.createForm.setValue({ ...fields, repeatPassphrase: fields.passphrase }); page.restoreForm.setValue(fields); select(page);
  await page.create(); await page.restore(); expect(fetcher).not.toHaveBeenCalled();
  expect((fixture.nativeElement as HTMLElement).querySelector('form')).toBeNull();
});
it('requires matching bounded passphrases, downloads the binary response, and clears secrets', async () => {
  const fetcher = vi.fn<typeof fetch>().mockImplementation(path => Promise.resolve(pathOf(path).startsWith('/api/v1/audit') ? Response.json(history) : new Response('encrypted', { headers: {
    'Content-Type': 'application/octet-stream', 'Content-Disposition': `attachment; filename="${filename}"`,
  } }))); vi.stubGlobal('fetch', fetcher);
  const createUrl = vi.fn(() => 'blob:test'), revoke = vi.fn();
  vi.stubGlobal('URL', class extends URL { static override createObjectURL = createUrl; static override revokeObjectURL = revoke; });
  const clicked: string[] = [];
  vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) { clicked.push(this.download); });
  const fixture = await render(), page = fixture.componentInstance;
  page.createForm.setValue({ ...fields, repeatPassphrase: 'does not match' }); await page.create(); expect(mutations(fetcher)).toEqual([]);
  page.createForm.patchValue({ passphrase: 'x'.repeat(129), repeatPassphrase: 'x'.repeat(129) }); expect(page.createForm.invalid).toBe(true);
  page.createForm.setValue({ ...fields, repeatPassphrase: fields.passphrase });
  vi.useFakeTimers(); await page.create();
  expect(clicked).toEqual([filename]); expect(createUrl).toHaveBeenCalled();
  const [path, init] = mutations(fetcher)[0]!; expect(path).toBe('/api/v1/backup');
  expect(JSON.parse(init?.body as string)).toEqual(fields); expect(new Headers(init?.headers).get('X-CSRF-Token')).toBe(sessionFixture.csrfToken);
  expect(init?.credentials).toBe('same-origin'); expect(init?.redirect).toBe('error');
  expect(page.createForm.getRawValue()).toEqual({ currentPassword: '', passphrase: '', repeatPassphrase: '' });
  await vi.advanceTimersByTimeAsync(1000); expect(revoke).toHaveBeenCalledWith('blob:test');
});
it('lists the backup history from the audit log and opens the create and restore modals on demand', async () => {
  const fetcher = vi.fn<typeof fetch>().mockImplementation(() => Promise.resolve(Response.json(history))); vi.stubGlobal('fetch', fetcher);
  const fixture = await render(), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
  await vi.waitFor(() => expect(page.events()).toHaveLength(1)); fixture.detectChanges();
  const url = new URL(pathOf(fetcher.mock.calls[0]![0]), 'http://npc.test');
  expect(url.pathname).toBe('/api/v1/audit'); expect(url.searchParams.get('objectType')).toBe('backup');
  expect(root.querySelector('tbody')?.textContent).toContain('admin@example.test'); expect(page.lastBackup()?.id).toBe(9);
  const dialog = (id: string) => root.querySelector(`dialog[aria-labelledby="${id}-title"]`)!;
  expect(dialog('backup-create').hasAttribute('open')).toBe(false); expect(dialog('backup-restore').hasAttribute('open')).toBe(false);
  page.openCreate(); fixture.detectChanges(); expect(dialog('backup-create').hasAttribute('open')).toBe(true);
  page.createDialog()?.close(); page.openRestore(); fixture.detectChanges(); expect(dialog('backup-restore').hasAttribute('open')).toBe(true);
  expect(dialog('backup-restore').textContent).toContain('Everything on this instance is replaced.');
  expect(mutations(fetcher)).toEqual([]);
});
it('rejects oversized/empty files before upload', async () => {
  const fixture = await render(), page = fixture.componentInstance;
  const large = new File(['x'], 'large.npcbak'); Object.defineProperty(large, 'size', { value: BACKUP_MAX_BYTES + 1 });
  select(page, large); expect(page.selectedFile()).toBeNull(); expect(page.fileError()).toContain('64 MiB');
  select(page, new File([], 'empty.npcbak')); expect(page.selectedFile()).toBeNull();
  select(page); expect(page.selectedFile()?.name).toBe('backup.npcbak'); expect(page.fileError()).toBe('');
});
it('uses app-confirm and cancellation performs no health probe or upload', async () => {
  const fetcher = vi.fn<typeof fetch>(); vi.stubGlobal('fetch', fetcher);
  const fixture = await render(), confirmation = await mountConfirm(), page = fixture.componentInstance;
  page.restoreForm.setValue(fields); select(page);
  const operation = page.restore();
  await answerConfirm(confirmation, operation, false);
  expect(TestBed.inject(ConfirmService).request()).toBeNull();
  expect(mutations(fetcher)).toEqual([]); expect(page.restarting()).toBeNull();
});
it('uploads FormData after confirmation, waits for a new process, then navigates to login', async () => {
  let healthCalls = 0;
  const fetcher = vi.fn<typeof fetch>().mockImplementation((path) => {
    if (path === '/healthz') {
      healthCalls++;
      if (healthCalls === 3) return Promise.reject(new Error('Restarting'));
      return Promise.resolve(Response.json({ status: 'ok', version: '0.1.1', uptimeSeconds: healthCalls <= 2 ? 100 + (healthCalls - 1) * 2 : 1 }));
    }
    return Promise.resolve(Response.json(accepted, { status: 202 }));
  }); vi.stubGlobal('fetch', fetcher);
  const fixture = await render(), page = fixture.componentInstance;
  const navigate = vi.spyOn(TestBed.inject(Router), 'navigateByUrl').mockResolvedValue(true);
  vi.spyOn(TestBed.inject(ConfirmService), 'ask').mockResolvedValue(true);
  page.restoreForm.setValue(fields); select(page);
  vi.useFakeTimers(); await page.restore(); fixture.detectChanges();
  expect((fixture.nativeElement as HTMLElement).textContent).toContain('Restarting…');
  const call = fetcher.mock.calls.find(([path]) => path === '/api/v1/backup/restore')!;
  expect(call[1]?.body).toBeInstanceOf(FormData); const form = call[1]?.body as FormData;
  expect(form.get('passphrase')).toBe(fields.passphrase); expect(form.get('currentPassword')).toBe(fields.currentPassword);
  expect(form.get('file')).toBeInstanceOf(File); expect(new Headers(call[1]?.headers).has('Content-Type')).toBe(false);
  expect(new Headers(call[1]?.headers).get('X-CSRF-Token')).toBe(sessionFixture.csrfToken);
  expect(page.restoreForm.getRawValue()).toEqual({ currentPassword: '', passphrase: '' }); expect(page.session.user()).toBeNull();
  await vi.advanceTimersByTimeAsync(2000); expect(navigate).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(2000); expect(navigate).not.toHaveBeenCalled();
  await vi.advanceTimersByTimeAsync(2000); expect(navigate).toHaveBeenCalledWith('/login');
  fixture.destroy(); const count = fetcher.mock.calls.length; await vi.advanceTimersByTimeAsync(10000); expect(fetcher).toHaveBeenCalledTimes(count);
});
it('shows the fixed wrong-passphrase error without entering restart, and clears form secrets', async () => {
  vi.stubGlobal('fetch', vi.fn<typeof fetch>().mockImplementation(path => Promise.resolve(path === '/healthz'
    ? Response.json({ status: 'ok', version: '0.1.1', uptimeSeconds: 100 })
    : Response.json({ error: { code: 'validation', message: 'Backup file is invalid or the passphrase is wrong' } }, { status: 400 }))));
  const fixture = await render(), page = fixture.componentInstance;
  vi.spyOn(TestBed.inject(ConfirmService), 'ask').mockResolvedValue(true);
  page.restoreForm.setValue(fields); select(page); await page.restore(); fixture.detectChanges();
  expect(page.state.error()).toBe('Backup file is invalid or the passphrase is wrong'); expect(page.restarting()).toBeNull();
  expect(page.restoreForm.controls.passphrase.value).toBe(''); expect(page.session.user()).not.toBeNull();
});
it('rejects malformed download/restore contracts and network failures', async () => {
  await render(); const api = TestBed.inject(BackupApi);
  const fetcher = vi.fn<typeof fetch>().mockResolvedValue(Response.json({ invalid: true })); vi.stubGlobal('fetch', fetcher);
  await expect(api.create(fields)).rejects.toMatchObject({ code: 'invalid_response' });
  fetcher.mockResolvedValue(Response.json({}, { status: 202 }));
  await expect(api.restore(new File(['x'], 'file'), fields)).rejects.toMatchObject({ code: 'invalid_response' });
  fetcher.mockRejectedValue(new Error('offline'));
  await expect(api.create(fields)).rejects.toMatchObject({ code: 'network' });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
