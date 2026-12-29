import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { ChannelInputSchema, ChannelSchema, EventTypeSchema, defaultRouting } from '@npc/shared';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { settingsFixture } from '../hosts/testing';
import { answerConfirm, mountConfirm } from '../ui/confirm/confirm.testing';
import { applyFixture, emailFixture, eventFixture, fetchPath, jsonBody, outboxFixture, p3Fetch, renderP3, stamp, telegramFixture, testFixture } from '../updates/testing';
import { ChannelEditorComponent, quietMinutes } from './channel-editor';
import { ChannelsComponent } from './channels';
import { NotificationLogsComponent } from './logs';
import { NotificationSettingsComponent } from './settings';

const token = `123456789:${'A'.repeat(35)}`;
function createdResponse(init?: RequestInit): Response {
  const { secret, ...input } = ChannelInputSchema.parse(jsonBody(init));
  return Response.json(ChannelSchema.parse({ ...input, id: 7, hasSecret: !!secret, lastTestAt: null, lastTestOk: null, createdAt: stamp, updatedAt: stamp }), { status: 201 });
}
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
describe('Notification pages', () => {
  it('renders channel metadata, quiet hours and prior test results without console errors', async () => {
    const errors = vi.spyOn(console, 'error'), mock = p3Fetch(); const fixture = await renderP3(ChannelsComponent), root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain('Operations'); expect(root.textContent).toContain('Security mail'); expect(root.textContent).toContain('22:00 – 07:00'); expect(root.textContent).toContain('Passed');
    expect(root.querySelector('[role="alert"]')).toBeNull(); expect(errors).not.toHaveBeenCalled();
    expect(root.querySelector('app-page-header h1')?.textContent).toBe('Notifications');
    expect(Array.from(root.querySelectorAll('.stats .value'), value => value.textContent?.trim())).toEqual(['2 / 2', '3', '1', expect.any(String), expect.any(String)]);
    expect(root.querySelector('tbody tr td')?.textContent).toContain('Chat -1001234567890'); expect(root.querySelectorAll('tbody tr')[1]?.textContent).toContain('smtp.example.com:587 · 2 recipients');
    expect(mock.mock.calls.map(([input]) => fetchPath(input)).filter(path => path.includes('/outbox')).sort()).toEqual(['/api/v1/notifications/outbox?page=1&perPage=1&channelId=1', '/api/v1/notifications/outbox?page=1&perPage=1&channelId=2']);
    expect(root.querySelector('tbody tr td:nth-child(6)')?.textContent).toContain('Failed');
  });
  it.each(['events', 'delivery'])('renders the %s log with safely escaped data', async page => {
    const errors = vi.spyOn(console, 'error'); p3Fetch(); const fixture = await renderP3(NotificationLogsComponent, page), root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('app-data-table table')).not.toBeNull(); expect(root.querySelector('[role="alert"]')).toBeNull(); expect(errors).not.toHaveBeenCalled(); expect(root.querySelector('script, img, [style]')).toBeNull();
    if (page === 'events') {
      expect(root.textContent).toContain(eventFixture.body); expect(root.querySelector('tbody')?.textContent).toContain('4');
      fixture.componentInstance.showEvent(eventFixture); fixture.detectChanges();
      expect(root.querySelector('dialog[open] pre')?.textContent).toContain('<script>escaped</script>'); expect(root.querySelector('dialog[open]')?.textContent).toContain(eventFixture.key);
    } else {
      expect(root.textContent).toContain('Synthetic delivery failure'); expect(root.textContent).toContain('20');
      fixture.componentInstance.showDelivery(outboxFixture); fixture.detectChanges();
      expect(root.querySelector('dialog[open]')?.textContent).toContain('Synthetic delivery failure'); expect(root.querySelector('dialog[open]')?.textContent).toContain('Event 3');
    }
    expect(root.querySelector('script, img, [style]')).toBeNull();
  });
  it.each(['viewer', 'operator'] as const)('keeps channel mutations hidden and handler guarded for %s', async role => {
    const mock = p3Fetch(); const fixture = await renderP3(ChannelsComponent, 'channels', role), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    expect(root.textContent).toContain('Read only'); expect(root.querySelector('input[type=password]')).toBeNull();
    expect(Array.from(root.querySelectorAll('tbody button'), button => button.getAttribute('aria-label'))).toEqual(['Details for Operations', 'Details for Security mail']);
    expect(Array.from(root.querySelectorAll('button')).some(button => /Add channel|Send|Edit|Disable|Enable|Delete/.test(`${button.textContent} ${button.getAttribute('aria-label') ?? ''}`))).toBe(false);
    page.showDetails(emailFixture); fixture.detectChanges();
    expect(root.querySelector('dialog[open]')?.textContent).toContain('security@example.com'); expect(root.querySelector('dialog[open]')?.textContent).toContain('Secret stored');
    expect(root.querySelector('dialog[open] [data-variant=primary]')).toBeNull();
    page.open(); await page.test(telegramFixture); await page.toggle(telegramFixture); await page.remove(telegramFixture); await page.editor().save(); expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
  });
  it.each(['viewer', 'operator'] as const)('keeps queued and failed delivery retry hidden and handler guarded for %s', async role => {
    const mock = p3Fetch(); const fixture = await renderP3(NotificationLogsComponent, 'delivery', role), root = fixture.nativeElement as HTMLElement; await fixture.componentInstance.retry(outboxFixture);
    expect(root.querySelector('tbody button[aria-label^="Retry"]')).toBeNull(); expect(root.querySelector('tbody button[aria-label="Details for delivery 4"]')).not.toBeNull(); expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
    fixture.componentInstance.showDelivery(outboxFixture); fixture.detectChanges(); expect(root.querySelector('dialog[open]')?.textContent).not.toContain('Retry');
    await fixture.componentInstance.retry({ ...outboxFixture, status: 'queued', attempts: 7 });
    expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
  });
});

describe('Channel editor contract', () => {
  it('creates Telegram with the full default routing, credentials and quiet pair', async () => {
    const mock = p3Fetch((_path, init) => init?.method === 'POST' ? createdResponse(init) : undefined);
    const fixture = await renderP3(ChannelsComponent); await mountConfirm(); const page = fixture.componentInstance; page.open(); const editor = page.editor();
    editor.form.patchValue({ name: 'Ops bot', chatId: '-1001234567890', threadId: 42, secret: token, quietFrom: '22:00', quietTo: '07:00' }); fixture.detectChanges();
    expect(editor.form.valid).toBe(true); expect((fixture.nativeElement as HTMLElement).querySelectorAll('[id^="route-"]')).toHaveLength(EventTypeSchema.options.length);
    await editor.save(); fixture.detectChanges();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'POST')![1])).toEqual({ kind: 'telegram', name: 'Ops bot', enabled: true, threshold: 'high', digestHour: 8, quietFrom: 1320, quietTo: 420, routing: defaultRouting, config: { chatId: '-1001234567890', threadId: 42 }, secret: token });
    expect(editor.fields.secret.value).toBe(''); expect(page.channels().some(channel => channel.name === 'Ops bot')).toBe(true); expect((fixture.nativeElement as HTMLElement).textContent).not.toContain(token);
  });
  it('creates authenticated Email with comma/newline recipients per severity', async () => {
    const mock = p3Fetch((_path, init) => init?.method === 'POST' ? createdResponse(init) : undefined);
    const fixture = await renderP3(ChannelEditorComponent); await mountConfirm(); const page = fixture.componentInstance; page.open();
    page.form.patchValue({ kind: 'email', name: 'Mail relay', host: 'smtp.example.com', port: 465, security: 'tls', username: 'npc@example.com', secret: 'synthetic-smtp-password', from: 'npc@example.com', critical: ' oncall@example.com, second@example.com\nthird@example.com ', high: 'security@example.com' });
    expect(page.form.valid).toBe(true); await page.save();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'POST')![1])).toEqual({ kind: 'email', name: 'Mail relay', enabled: true, threshold: 'high', digestHour: 8, quietFrom: null, quietTo: null, routing: defaultRouting,
      config: { host: 'smtp.example.com', port: 465, security: 'tls', username: 'npc@example.com', from: 'npc@example.com', recipients: { critical: ['oncall@example.com', 'second@example.com', 'third@example.com'], high: ['security@example.com'], medium: [], low: [] } }, secret: 'synthetic-smtp-password' });
    expect(page.fields.secret.value).toBe('');
  });
  it('allows unauthenticated SMTP without a secret but requires one when username is set', async () => {
    const mock = p3Fetch((_path, init) => init?.method === 'POST' ? createdResponse(init) : undefined);
    const fixture = await renderP3(ChannelEditorComponent); await mountConfirm(); const page = fixture.componentInstance; page.open();
    page.form.patchValue({ kind: 'email', name: 'Relay', host: 'smtp.example.com', from: 'npc@example.com', high: 'security@example.com', username: 'npc' });
    expect(page.form.invalid).toBe(true); await page.save(); expect(mock.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false);
    page.fields.username.setValue(''); expect(page.form.valid).toBe(true); await page.save(); expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'POST')![1])).not.toHaveProperty('secret');
  });
  it('uses the settings default threshold and resets every routing entry without aliasing defaults', async () => {
    p3Fetch((path, init) => path === '/settings' && init?.method === 'GET' ? Response.json({ ...settingsFixture, notifications: { ...settingsFixture.notifications, defaultThreshold: 'critical' } }) : undefined);
    const fixture = await renderP3(ChannelsComponent); await mountConfirm(); fixture.componentInstance.open(); const page = fixture.componentInstance.editor();
    expect(page.fields.threshold.value).toBe('critical'); page.fields.routing.controls['advisory']!.setValue('off'); expect(defaultRouting.advisory).toBe('immediate'); page.resetRouting();
    expect(page.fields.routing.getRawValue()).toEqual(defaultRouting); expect(Object.keys(page.fields.routing.controls).sort()).toEqual([...EventTypeSchema.options].sort());
  });
  it.each([telegramFixture, emailFixture])('edits $kind without kind or a blank secret in the patch', async channel => {
    const mock = p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ ...channel, name: 'Renamed' }) : undefined);
    const fixture = await renderP3(ChannelEditorComponent); await mountConfirm(); const page = fixture.componentInstance; page.open(channel); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('#channel-kind')).toBeNull(); expect(page.fields.secret.value).toBe(''); page.fields.name.setValue('Renamed'); await page.save();
    const body = jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1]); expect(body).not.toHaveProperty('kind'); expect(body).not.toHaveProperty('secret'); expect(body).toMatchObject({ name: 'Renamed', config: channel.config, routing: channel.routing });
  });
  it('supports secret replacement and explicit clearing on a disabled channel', async () => {
    const mock = p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ ...telegramFixture, enabled: false, hasSecret: false }) : undefined);
    const fixture = await renderP3(ChannelEditorComponent); await mountConfirm(); const page = fixture.componentInstance; page.open(telegramFixture);
    page.fields.secret.setValue(token); await page.save(); expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toHaveProperty('secret', token);
    page.open(telegramFixture); page.fields.clearSecret.setValue(true); expect(page.form.invalid).toBe(true); page.fields.enabled.setValue(false); expect(page.form.valid).toBe(true); await page.save();
    expect(jsonBody(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH').at(-1)![1])).toHaveProperty('secret', null); expect(page.fields.secret.value).toBe('');
  });
  it('validates bot tokens, quiet hour pairs, recipients and required credentials when enabling', async () => {
    const mock = p3Fetch(); const fixture = await renderP3(ChannelEditorComponent); await mountConfirm(); const page = fixture.componentInstance; page.open();
    page.form.patchValue({ name: 'Bad bot', chatId: '1234', secret: 'invalid-token' }); expect(page.form.invalid).toBe(true); page.fields.secret.setValue(token); page.fields.quietFrom.setValue('22:00'); expect(page.form.invalid).toBe(true);
    expect(quietMinutes('24:00')).toBeNaN(); expect(quietMinutes('09:60')).toBeNaN();
    page.open({ ...telegramFixture, enabled: false, hasSecret: false }); page.fields.enabled.setValue(true); expect(page.form.invalid).toBe(true);
    page.open(emailFixture); page.form.patchValue({ critical: '', high: '' }); expect(page.form.invalid).toBe(true); page.fields.high.setValue('not-an-email'); expect(page.form.invalid).toBe(true);
    await page.save(); expect(mock.mock.calls.some(([, init]) => init?.method !== 'GET')).toBe(false);
  });
  it('erases a typed secret after failed save and when the dialog closes', async () => {
    p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ error: { code: 'internal', message: 'Synthetic save failure' } }, { status: 500 }) : undefined);
    const fixture = await renderP3(ChannelEditorComponent); await mountConfirm(); const page = fixture.componentInstance; page.open(emailFixture); page.fields.secret.setValue('synthetic-smtp-password'); await page.save(); expect(page.fields.secret.value).toBe(''); expect(page.state.error()).toContain('Synthetic save failure');
    page.fields.secret.setValue('another-password'); page.dialog().close(); expect(page.fields.secret.value).toBe(''); expect(page.form.touched).toBe(false);
  });
});

describe('Channel editor modal', () => {
  it('opens the first tab with an error after a failed save attempt and marks every invalid tab', async () => {
    const mock = p3Fetch(); const fixture = await renderP3(ChannelEditorComponent); await mountConfirm(); const page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement; page.open();
    page.form.patchValue({ kind: 'email', name: 'Mail relay', host: 'smtp.example.com', from: 'npc@example.com' }); page.tab.set('routing'); fixture.detectChanges();
    await page.save(); fixture.detectChanges();
    expect(page.tab()).toBe('recipients'); expect(root.querySelector('#channel-tab-recipients .dot-error')).not.toBeNull(); expect(root.querySelector('#channel-tab-channel .dot-error')).toBeNull();
    expect(root.querySelector('#channel-panel-recipients')?.textContent).toContain('Provide at least one email recipient');
    page.fields.name.setValue(''); page.fields.high.setValue('security@example.com'); await page.save(); fixture.detectChanges();
    expect(page.tab()).toBe('channel'); expect(root.querySelector('#channel-panel-channel .error')?.textContent).not.toBe('');
    expect(mock.mock.calls.some(([, init]) => init?.method !== 'GET')).toBe(false);
  });
  it('asks before discarding a dirty form and keeps it open on Cancel', async () => {
    p3Fetch(); const fixture = await renderP3(ChannelEditorComponent), host = await mountConfirm(), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement; page.open(telegramFixture); fixture.detectChanges();
    expect(root.querySelector('#channel-kind')).toBeNull(); expect(root.querySelector('.kind-line')?.textContent).toContain('Telegram');
    page.fields.name.setValue('Renamed'); page.form.markAsDirty();
    await answerConfirm(host, page.dialog().requestClose(), false); expect(root.querySelector('dialog')?.open).toBe(true); expect(page.fields.name.value).toBe('Renamed');
    page.fields.secret.setValue(token);
    await answerConfirm(host, page.dialog().requestClose()); expect(root.querySelector('dialog')?.open).toBe(false); expect(page.fields.secret.value).toBe('');
  });
  it('offers Telegram and Email as type cards only when creating, and hides the recipients tab for Telegram', async () => {
    p3Fetch(); const fixture = await renderP3(ChannelEditorComponent); await mountConfirm(); const page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement; page.open(); fixture.detectChanges();
    expect(Array.from(root.querySelectorAll<HTMLInputElement>('#channel-kind input[type=radio]'), input => input.value)).toEqual(['telegram', 'email']);
    expect(root.querySelector('#channel-tab-recipients')).toBeNull(); expect(root.querySelector('#telegram-chat')).not.toBeNull();
    const email = root.querySelector<HTMLInputElement>('#channel-kind input[value=email]')!; email.click(); email.dispatchEvent(new Event('change')); fixture.detectChanges();
    expect(page.fields.kind.value).toBe('email'); expect(root.querySelector('#channel-tab-recipients')).not.toBeNull(); expect(root.querySelector('#smtp-host')).not.toBeNull();
    page.fields.security.setValue('tls'); page.setSecurity('tls'); expect(page.fields.port.value).toBe(465);
  });
});

describe('Channel actions', () => {
  it('toggles enabled using the minimal patch', async () => {
    const mock = p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ ...telegramFixture, enabled: false }) : undefined);
    const fixture = await renderP3(ChannelsComponent); await fixture.componentInstance.toggle(telegramFixture); expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toEqual({ enabled: false }); expect(fixture.componentInstance.channels()[0]?.enabled).toBe(false);
  });
  it.each([false, true])('renders the full test result (ok=%s) with no request body and a 30 second deadline', async ok => {
    const mock = p3Fetch((_path, init) => init?.method === 'POST' ? Response.json({ ...testFixture, ok, error: ok ? null : testFixture.error }) : undefined), timeout = vi.spyOn(AbortSignal, 'timeout');
    const fixture = await renderP3(ChannelsComponent); await fixture.componentInstance.test(telegramFixture); fixture.detectChanges(); const root = fixture.nativeElement as HTMLElement;
    expect(mock.mock.calls.find(([, init]) => init?.method === 'POST')?.[1]?.body).toBeUndefined(); expect(timeout).toHaveBeenCalledWith(30_000); expect(root.textContent).toContain(ok ? 'Test delivered' : 'Test failed'); expect(root.textContent).toContain('125 ms'); expect(root.querySelector('script')).toBeNull();
    const callout = root.querySelector('.callout[role="status"]')!; expect(callout.classList.contains(ok ? 'success' : 'danger')).toBe(true); expect(callout.textContent).toContain('Operations');
    if (!ok) expect(callout.textContent).toContain(testFixture.error);
    expect(fixture.componentInstance.channels()[0]?.lastTestOk).toBe(ok);
    callout.querySelector<HTMLButtonElement>('button[aria-label="Dismiss test result"]')!.click(); fixture.detectChanges(); expect(root.querySelector('.callout[role="status"]')).toBeNull();
  });
  it('confirms deletion, preserves on Cancel, and accepts the 204 response', async () => {
    const mock = p3Fetch((_path, init) => init?.method === 'DELETE' ? new Response(null, { status: 204 }) : undefined);
    const fixture = await renderP3(ChannelsComponent), host = await mountConfirm(), page = fixture.componentInstance;
    await answerConfirm(host, page.remove(telegramFixture), false); expect(mock.mock.calls.some(([, init]) => init?.method === 'DELETE')).toBe(false); expect(page.channels()).toHaveLength(2);
    await answerConfirm(host, page.remove(telegramFixture)); expect(page.channels()).toHaveLength(1); expect(fetchPath(mock.mock.calls.find(([, init]) => init?.method === 'DELETE')![0])).toBe('/api/v1/notifications/channels/1');
  });
});

describe('Event and delivery filters and retries', () => {
  it('sends inclusive UTC event filters and preserves them while paginating', async () => {
    const mock = p3Fetch(); const fixture = await renderP3(NotificationLogsComponent, 'events'), page = fixture.componentInstance;
    page.filters.patchValue({ type: 'advisory', severity: 'high', from: '2026-10-30T08:00', to: '2026-10-31T08:00' }); page.applyFilters(); await fixture.whenStable(); page.paginate(2); await fixture.whenStable();
    const query = new URL(fetchPath(mock.mock.calls.at(-1)![0]), 'http://npc.test').searchParams;
    expect(Object.fromEntries(query)).toEqual({ page: '2', perPage: '50', type: 'advisory', severity: 'high', from: new Date('2026-10-30T08:00').toISOString(), to: new Date('2026-10-31T08:00').toISOString() });
  });
  it('rejects reversed or malformed dates before fetching', async () => {
    const mock = p3Fetch(); const fixture = await renderP3(NotificationLogsComponent, 'events'), page = fixture.componentInstance;
    page.filters.patchValue({ from: '2026-11-02T00:00', to: '2026-11-01T00:00' }); expect(page.filters.invalid).toBe(true); page.applyFilters(); await fixture.whenStable(); expect(mock).toHaveBeenCalledTimes(1);
    page.filters.patchValue({ from: 'invalid-date', to: '' }); expect(page.filters.invalid).toBe(true);
  });
  it('filters the outbox by status/channel and requeues a failed row without a body', async () => {
    let retried = false;
    const mock = p3Fetch((path, init) => {
      if (init?.method === 'POST') { retried = true; return Response.json({ ...outboxFixture, status: 'queued', attempts: 0, lastError: null, nextAttemptAt: stamp }); }
      if (retried && path.startsWith('/notifications/outbox?')) return Response.json({ items: [], page: 1, perPage: 50, total: 0 });
      return undefined;
    });
    const fixture = await renderP3(NotificationLogsComponent, 'delivery'), page = fixture.componentInstance; page.filters.patchValue({ status: 'failed', channelId: '1' }); page.applyFilters(); await fixture.whenStable();
    expect(mock.mock.calls.map(([input]) => fetchPath(input))).toContain('/api/v1/notifications/outbox?page=1&perPage=50&status=failed&channelId=1'); await page.retry(outboxFixture);
    const call = mock.mock.calls.find(([, init]) => init?.method === 'POST')!; expect(fetchPath(call[0])).toBe('/api/v1/notifications/outbox/4/retry'); expect(call[1]?.body).toBeUndefined(); expect(page.outbox()).toEqual([]);
    await page.retry({ ...outboxFixture, status: 'sent' }); expect(mock.mock.calls.filter(([, init]) => init?.method === 'POST')).toHaveLength(1);
  });
  it('offers Retry for queued and failed rows, expedites the queued row, and refuses sent rows', async () => {
    const queued = { ...outboxFixture, status: 'queued' as const, attempts: 7, nextAttemptAt: '2026-10-30T01:00:00.000Z' };
    const rows = [queued, { ...outboxFixture, id: 5 }, { ...outboxFixture, id: 6, status: 'sent' as const, sentAt: stamp }];
    const mock = p3Fetch((path, init) => {
      if (path === `/notifications/outbox/${queued.id}/retry` && init?.method === 'POST') return Response.json({ ...queued, nextAttemptAt: stamp });
      if (path.startsWith('/notifications/outbox?')) return Response.json({ items: rows, page: 1, perPage: 50, total: rows.length });
      return undefined;
    });
    const fixture = await renderP3(NotificationLogsComponent, 'delivery'), root = fixture.nativeElement as HTMLElement;
    const deliveries = root.querySelectorAll('tbody tr');
    expect(deliveries[0]?.querySelector('button[aria-label="Retry delivery 4"]')).not.toBeNull(); expect(deliveries[1]?.querySelector('button[aria-label="Retry delivery 5"]')).not.toBeNull();
    expect(deliveries[2]?.querySelector('button[aria-label^="Retry"]')).toBeNull();
    deliveries[0]!.querySelector<HTMLButtonElement>('button[aria-label^="Retry"]')!.click(); await fixture.whenStable(); fixture.detectChanges();
    const call = mock.mock.calls.find(([, init]) => init?.method === 'POST')!;
    expect(fetchPath(call[0])).toBe('/api/v1/notifications/outbox/4/retry'); expect(call[1]?.body).toBeUndefined();
    expect(new Headers(call[1]?.headers).get('X-CSRF-Token')).toBe('csrf-test-token'); expect(fixture.componentInstance.outbox()[0]?.attempts).toBe(7);
    await fixture.componentInstance.retry(rows[2]!); expect(mock.mock.calls.filter(([, init]) => init?.method === 'POST')).toHaveLength(1);
  });
});

describe('Notification settings', () => {
  it('picks the default threshold from choice cards and discards from the save bar', async () => {
    const mock = p3Fetch(); const fixture = await renderP3(NotificationSettingsComponent), page = fixture.componentInstance, root = fixture.nativeElement as HTMLElement;
    const cards = root.querySelectorAll<HTMLInputElement>('#default-threshold input[type=radio]'); expect(Array.from(root.querySelectorAll('#default-threshold .choice strong'), card => card.textContent)).toEqual(['critical', 'high', 'medium', 'low']);
    expect(cards[1]?.checked).toBe(true); cards[0]!.click(); cards[0]!.dispatchEvent(new Event('change')); fixture.detectChanges(); expect(page.form.controls.defaultThreshold.value).toBe('critical'); expect(root.querySelector('.save-bar .state')?.textContent).toBe('Unsaved changes');
    Array.from(root.querySelectorAll<HTMLButtonElement>('.save-bar button')).find(button => button.textContent === 'Discard')!.click(); fixture.detectChanges();
    expect(page.form.controls.defaultThreshold.value).toBe(settingsFixture.notifications.defaultThreshold); expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
  });
  it('renders and saves only changed settings through the settings envelope', async () => {
    const errors = vi.spyOn(console, 'error'); const mock = p3Fetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: { ...settingsFixture, notifications: { ...settingsFixture.notifications, wafDigest: false } }, apply: applyFixture }) : undefined);
    const fixture = await renderP3(NotificationSettingsComponent), page = fixture.componentInstance; expect(errors).not.toHaveBeenCalled(); page.form.controls.wafDigest.setValue(false); await page.save(); fixture.detectChanges();
    expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1])).toEqual({ notifications: { wafDigest: false } }); expect((fixture.nativeElement as HTMLElement).textContent).toContain('nginx: unchanged'); await page.save(); expect(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH')).toHaveLength(1);
  });
  it.each(['viewer', 'operator'] as const)('is read-only with a guarded save for %s', async role => {
    const mock = p3Fetch(); const fixture = await renderP3(NotificationSettingsComponent, 'settings', role), page = fixture.componentInstance;
    expect(page.form.disabled).toBe(true); expect((fixture.nativeElement as HTMLElement).querySelector('button[type=submit]')).toBeNull(); page.form.controls.wafDigest.setValue(false); await page.save(); expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
