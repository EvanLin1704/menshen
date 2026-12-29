import { TestBed } from '@angular/core/testing';
import type { ComponentFixture } from '@angular/core/testing';
import { Router, provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { ApiToken, Settings } from '@npc/shared';
import { routes } from '../app.routes';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { I18nService } from '../core/i18n/i18n';
import { mockFetch, pageOf, render, settingsFixture } from '../hosts/testing';
import { AccountComponent } from '../pages/account/account';
import { navigationFor } from '../shell/navigation';
import { ConfirmService } from '../ui/confirm/confirm';
import { ToastService } from '../ui/toast/toast.service';
import { AiAssistantComponent } from './ai-assistant';
import { sendsTokenInClearText } from './connection';

const day = 86_400_000;
const secret = 'npc_' + 'Ab1'.repeat(13) + 'Z';
const mcpToken: ApiToken = { id: 7, name: 'Laptop', prefix: 'npc_abcdEFGH', scopes: ['mcp'], expiresAt: new Date(Date.now() + 40 * day).toISOString(), lastUsedAt: null, createdAt: '2026-12-25T00:00:00Z' };
const scriptToken: ApiToken = { ...mcpToken, id: 6, name: 'Backup script', prefix: 'npc_scriptAA', scopes: ['read'] };
const settingsWith = (enabled: boolean): Settings => ({ ...settingsFixture, mcp: { enabled } });
const bodyOf = (init?: RequestInit): unknown => JSON.parse(init?.body as string) as unknown;

function api(enabled: boolean, extra: (path: string, init?: RequestInit) => Response | undefined = () => undefined) {
  return mockFetch((path, init) => {
    const custom = extra(path, init); if (custom) return custom;
    if (path === '/settings' && init?.method === 'PATCH') {
      const patch = bodyOf(init) as { mcp: { enabled: boolean } };
      return Response.json({ item: settingsWith(patch.mcp.enabled), apply: { generationId: null, status: 'unchanged' } });
    }
    if (path === '/settings') return Response.json(settingsWith(enabled));
    if (path.startsWith('/mcp/proposals?')) return Response.json(pageOf([]));
    if (path.startsWith('/api-tokens?')) return Response.json(pageOf([mcpToken, scriptToken]));
    if (path === '/api-tokens' && init?.method === 'POST') {
      const { name, scopes, expiresAt } = bodyOf(init) as ApiToken;
      return Response.json({ ...mcpToken, id: 8, name, scopes, expiresAt, prefix: secret.slice(0, 12), token: secret }, { status: 201 });
    }
    if (path.startsWith('/api-tokens/') && init?.method === 'DELETE') return new Response(null, { status: 204 });
    return undefined;
  });
}
const calls = (mock: ReturnType<typeof api>, method: string) => mock.mock.calls.filter(([, init]) => init?.method === method);
const rootOf = (fixture: ComponentFixture<unknown>) => fixture.nativeElement as HTMLElement;
const tokenRows = (root: HTMLElement) => root.querySelector('section[aria-labelledby=connect-title] tbody')?.textContent;
const dialogOf = (root: HTMLElement) => root.querySelector<HTMLDialogElement>('dialog[aria-labelledby="mcp-token-dialog-title"]')!;
const fieldText = (root: HTMLElement, id: string) => root.querySelector(`[aria-labelledby="${id}-label"] code`)?.textContent;
async function settle(fixture: ComponentFixture<unknown>) { await fixture.whenStable(); fixture.detectChanges(); await fixture.whenStable(); }
async function createThroughDialog(fixture: ComponentFixture<AiAssistantComponent>) {
  const root = rootOf(fixture);
  root.querySelector<HTMLButtonElement>('#mcp-create')!.click(); await settle(fixture);
  root.querySelector<HTMLButtonElement>('button[form="mcp-token-form"]')!.click(); await settle(fixture);
}
function clipboard(writeText: (value: string) => Promise<void>) { vi.stubGlobal('navigator', { userAgent: 'Mozilla/5.0', clipboard: { writeText } }); }

beforeEach(() => { localStorage.setItem('npc.language', 'en'); });
afterEach(() => { localStorage.clear(); sessionStorage.clear(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe('AI assistant state', () => {
  it('explains the feature while it is off and enables it through the settings API', async () => {
    const mock = api(false), fixture = await render(AiAssistantComponent), root = rootOf(fixture);
    expect(root.querySelector('app-badge')?.textContent).toBe('Disabled'); expect(root.querySelector('#mcp-toggle')?.textContent).toBe('Enable');
    expect(root.textContent).toContain('Every change takes effect only after an administrator approves it here.'); expect(root.textContent).toContain('What you can ask');
    expect(root.querySelector('#mcp-create')).toBeNull(); expect(root.querySelector('app-data-table')).toBeNull();
    expect(mock.mock.calls.map(([path]) => path)).toEqual(['/api/v1/settings', '/api/v1/mcp/proposals?page=1&perPage=200']);

    root.querySelector<HTMLButtonElement>('#mcp-toggle')!.click(); await settle(fixture);
    expect(calls(mock, 'PATCH').map(([path, init]) => [path, bodyOf(init)])).toEqual([['/api/v1/settings', { mcp: { enabled: true } }]]);
    expect(root.querySelector('app-badge')?.textContent).toBe('Enabled'); expect(root.querySelector('#mcp-toggle')?.textContent).toBe('Disable');
    expect(fieldText(root, 'mcp-address')).toBe(`${location.origin}/mcp`);
    expect([...root.querySelectorAll('section[aria-labelledby=connect-title] tbody strong')].map(name => name.textContent)).toEqual(['Laptop']);
    expect(tokenRows(root)).toContain('npc_abcdEFGH…'); expect(tokenRows(root)).toContain('Never'); expect(tokenRows(root)).toContain('Look up only');
  });
  it('disables it only after a confirmation that says existing tokens stop working', async () => {
    const mock = api(true), fixture = await render(AiAssistantComponent), root = rootOf(fixture);
    const ask = vi.spyOn(TestBed.inject(ConfirmService), 'ask').mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    const toggle = root.querySelector<HTMLButtonElement>('#mcp-toggle')!;
    toggle.click(); await settle(fixture);
    expect(ask.mock.calls[0]?.[0].message).toContain('Existing tokens stop working until you enable it again.'); expect(calls(mock, 'PATCH')).toHaveLength(0);
    toggle.click(); await settle(fixture);
    expect(calls(mock, 'PATCH').map(([, init]) => bodyOf(init))).toEqual([{ mcp: { enabled: false } }]);
    expect(root.querySelector('app-badge')?.textContent).toBe('Disabled'); expect(root.querySelector('#mcp-create')).toBeNull();
  });
  it('keeps the previous state and shows the reason when saving fails', async () => {
    api(false, (path, init) => init?.method === 'PATCH' ? Response.json({ error: { code: 'forbidden', message: 'Not allowed here' } }, { status: 403 }) : undefined);
    const fixture = await render(AiAssistantComponent), root = rootOf(fixture);
    root.querySelector<HTMLButtonElement>('#mcp-toggle')!.click(); await settle(fixture);
    expect(root.querySelector('app-badge')?.textContent).toBe('Disabled'); expect(root.querySelector('[role=alert]')?.textContent).toContain('Not allowed here');
  });
  it('offers a retry when the settings cannot be loaded', async () => {
    let failing = true;
    api(true, path => path === '/settings' && failing ? new Response('Unavailable', { status: 503 }) : undefined);
    const fixture = await render(AiAssistantComponent), root = rootOf(fixture);
    expect(root.querySelector('#mcp-toggle')).toBeNull();
    failing = false; root.querySelector<HTMLButtonElement>('[role=alert] button')!.click(); await settle(fixture);
    expect(root.querySelector('[role=alert]')).toBeNull(); expect(root.querySelector('#mcp-toggle')?.textContent).toBe('Disable');
  });
  it('renders the page in Traditional Chinese', async () => {
    localStorage.setItem('npc.language', 'zh-TW'); api(true);
    const fixture = await render(AiAssistantComponent), root = rootOf(fixture);
    expect(root.querySelector('h1')?.textContent).toBe('AI 助理'); expect(root.textContent).toContain('所有修改都要由管理員在此核准後才會套用。');
    expect(root.textContent).toContain('shop.example 的結帳頁為什麼出現 403？'); expect(root.textContent).toContain('幫我把 shop.example 轉到 10.0.0.5:3000，並申請憑證。'); expect(root.querySelector('#mcp-create')?.textContent).toBe('建立權杖');
    root.querySelector<HTMLButtonElement>('#mcp-create')!.click(); await settle(fixture);
    expect(root.querySelector<HTMLInputElement>('#mcp-token-name')?.value).toBe('AI 助理');
    TestBed.inject(I18nService).setLanguage('en'); await settle(fixture); expect(root.querySelector('h1')?.textContent).toBe('AI assistant');
  });
});

describe('AI assistant warnings', () => {
  it.each([
    ['http://192.0.2.10:81', true], ['http://npc.example.test', true], ['http://127.0.0.1.example.test', true], ['http://localhost.example.test', true],
    ['http://localhost:18081', false], ['http://npc.localhost', false], ['http://127.0.0.1:81', false], ['http://[::1]:81', false], ['https://admin.example.test', false],
  ])('judges %s', (url, warned) => { expect(sendsTokenInClearText(new URL(url))).toBe(warned); });
  it.each([['http://192.0.2.10:81', true], ['https://admin.example.test', false], ['http://localhost:18081', false]])('shows the page at %s with the HTTPS warning: %s', async (origin, warned) => {
    api(true); vi.stubGlobal('location', new URL(origin + '/ai-assistant'));
    const fixture = await render(AiAssistantComponent), root = rootOf(fixture), warning = root.querySelector('#mcp-clear-text');
    expect(warning !== null).toBe(warned); if (warned) expect(warning?.querySelector('a')?.getAttribute('href')).toBe('/security/admin');
    expect(root.querySelector('.note')?.textContent).toContain('IP addresses and request paths'); expect(root.querySelector('.note')?.textContent).toContain('query parameters are removed');
    expect(fieldText(root, 'mcp-address')).toBe(origin + '/mcp');
  });
});

describe('AI assistant tokens', () => {
  it('creates an mcp token with the chosen lifetime and shows it once with exact commands', async () => {
    const mock = api(true), logs = (['log', 'info', 'warn', 'error', 'debug'] as const).map(level => vi.spyOn(console, level));
    const written: string[] = []; clipboard(value => { written.push(value); return Promise.resolve(); });
    const fixture = await render(AiAssistantComponent), root = rootOf(fixture), dialog = dialogOf(root), before = location.href;
    root.querySelector<HTMLButtonElement>('#mcp-create')!.click(); await settle(fixture);
    expect(dialog.hasAttribute('open')).toBe(true); expect(root.querySelector<HTMLInputElement>('#mcp-token-name')?.value).toBe('AI assistant');
    expect([...dialog.querySelectorAll<HTMLInputElement>('input[type=radio]')].map(input => input.checked)).toEqual([true, false, false, true, false]);
    expect(dialog.querySelector('.access .choice')?.textContent).toBe('Look up and propose changesChanges take effect only after an administrator approves them.');
    const started = Date.now();
    root.querySelector<HTMLButtonElement>('button[form="mcp-token-form"]')!.click(); await settle(fixture);

    const body = bodyOf(calls(mock, 'POST')[0]?.[1]) as { expiresAt: string };
    expect(calls(mock, 'POST').map(([path]) => path)).toEqual(['/api/v1/api-tokens']);
    expect(body).toEqual({ name: 'AI assistant', scopes: ['mcp', 'mcp_propose'], expiresAt: body.expiresAt });
    expect(Math.abs(Date.parse(body.expiresAt) - started - 90 * day)).toBeLessThan(3_600_000);

    const address = `${location.origin}/mcp`;
    expect(fieldText(root, 'mcp-token')).toBe(secret);
    expect(fieldText(root, 'mcp-claude')).toBe(`claude mcp add --transport http menshen ${address} --header "Authorization: Bearer ${secret}"`);
    expect(fieldText(root, 'mcp-codex-variable')).toBe(`export MENSHEN_MCP_TOKEN=${secret}`);
    expect(fieldText(root, 'mcp-codex')).toBe(`codex mcp add menshen --url ${address} --bearer-token-env-var MENSHEN_MCP_TOKEN`);
    expect(fieldText(root, 'mcp-other-address')).toBe(address); expect(fieldText(root, 'mcp-other-header')).toBe(`Authorization: Bearer ${secret}`);
    expect(document.activeElement).toBe(dialog.querySelector('.created'));

    const shown = () => [...dialog.querySelectorAll<HTMLElement>('[role=tabpanel]')].filter(panel => !panel.hidden).map(panel => panel.id);
    expect(shown()).toEqual(['mcp-client-panel-claude']); root.querySelector<HTMLButtonElement>('#mcp-client-tab-codex')!.click(); await settle(fixture); expect(shown()).toEqual(['mcp-client-panel-codex']);
    root.querySelector<HTMLButtonElement>('#mcp-claude-copy')!.click(); await settle(fixture);
    expect(written).toEqual([fieldText(root, 'mcp-claude')]); expect(root.querySelector('#mcp-claude-copy')?.textContent).toContain('Copied');

    const ask = vi.spyOn(TestBed.inject(ConfirmService), 'ask');
    dialog.querySelector<HTMLButtonElement>('header button')!.click(); await settle(fixture);
    expect(ask).not.toHaveBeenCalled(); expect(dialog.hasAttribute('open')).toBe(false);
    expect(root.innerHTML).not.toContain(secret); expect(fixture.componentInstance.token()).toBe('');
    expect([...root.querySelectorAll('section[aria-labelledby=connect-title] tbody strong')].map(name => name.textContent)).toEqual(['AI assistant', 'Laptop']);
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain(secret); expect(location.href).toBe(before);
    expect(mock.mock.calls.some(([path]) => JSON.stringify(path).includes(secret))).toBe(false);
    expect(logs.flatMap(log => log.mock.calls).some(args => JSON.stringify(args).includes(secret))).toBe(false);
    expect(JSON.stringify(TestBed.inject(ToastService).items())).not.toContain(secret);
  });
  it('sends the name, the look-up-only scope and the 365-day lifetime within the server limit', async () => {
    const mock = api(true), fixture = await render(AiAssistantComponent), root = rootOf(fixture);
    root.querySelector<HTMLButtonElement>('#mcp-create')!.click(); await settle(fixture);
    const name = root.querySelector<HTMLInputElement>('#mcp-token-name')!; name.value = '  Desktop '; name.dispatchEvent(new Event('input'));
    root.querySelectorAll<HTMLInputElement>('.access input')[1]!.click(); root.querySelectorAll<HTMLInputElement>('.lifetimes input')[2]!.click(); await settle(fixture);
    const started = Date.now(); root.querySelector<HTMLButtonElement>('button[form="mcp-token-form"]')!.click(); await settle(fixture);
    const body = bodyOf(calls(mock, 'POST')[0]?.[1]) as { name: string; scopes: string[]; expiresAt: string }, lifetime = Date.parse(body.expiresAt) - started;
    expect(body.name).toBe('Desktop'); expect(body.scopes).toEqual(['mcp']); expect(lifetime).toBeLessThan(365 * day); expect(lifetime).toBeGreaterThan(364 * day);
  });
  it('does not send an empty name and keeps the form open when the server refuses', async () => {
    const mock = api(true, (path, init) => init?.method === 'POST' ? Response.json({ error: { code: 'forbidden', message: 'Not allowed here' } }, { status: 403 }) : undefined);
    const fixture = await render(AiAssistantComponent), root = rootOf(fixture), page = fixture.componentInstance;
    page.openToken(); page.form.controls.name.setValue(''); await page.createToken(); await settle(fixture);
    expect(calls(mock, 'POST')).toHaveLength(0); expect(dialogOf(root).querySelector('.error')?.textContent).not.toBe('');
    page.form.controls.name.setValue('Laptop'); await page.createToken(); await settle(fixture);
    expect(dialogOf(root).querySelector('[role=alert]')?.textContent).toContain('Not allowed here'); expect(dialogOf(root).hasAttribute('open')).toBe(true); expect(page.token()).toBe('');
  });
  it('asks before closing when nothing that contains the token was copied', async () => {
    api(true); clipboard(() => Promise.resolve());
    const fixture = await render(AiAssistantComponent), root = rootOf(fixture), dialog = dialogOf(root);
    await createThroughDialog(fixture);
    const ask = vi.spyOn(TestBed.inject(ConfirmService), 'ask').mockResolvedValue(false), close = dialog.querySelector<HTMLButtonElement>('header button')!;
    root.querySelector<HTMLButtonElement>('#mcp-codex-copy')!.click(); await settle(fixture); close.click(); await settle(fixture);
    expect(ask).toHaveBeenCalledTimes(1); expect(dialog.hasAttribute('open')).toBe(true); expect(fieldText(root, 'mcp-token')).toBe(secret);
    root.querySelector<HTMLButtonElement>('#mcp-codex-variable-copy')!.click(); await settle(fixture); close.click(); await settle(fixture);
    expect(ask).toHaveBeenCalledTimes(1); expect(dialog.hasAttribute('open')).toBe(false); expect(root.innerHTML).not.toContain(secret);
  });
  it.each([['rejects', { writeText: () => Promise.reject(new DOMException('Denied', 'NotAllowedError')) }], ['is missing on a plain HTTP page', undefined]])('shows a copy failure when the clipboard %s', async (_case, value) => {
    api(true); vi.stubGlobal('navigator', { userAgent: 'Mozilla/5.0', clipboard: value });
    const fixture = await render(AiAssistantComponent), root = rootOf(fixture);
    await createThroughDialog(fixture);
    root.querySelector<HTMLButtonElement>('#mcp-token-copy')!.click(); await settle(fixture);
    expect(root.querySelector('[aria-labelledby="mcp-token-label"] [role=alert]')?.textContent).toBe('Copy failed. Select the text and copy it manually.');
    expect(root.querySelector('#mcp-token-copy')?.textContent).toContain('Copy '); expect(fixture.componentInstance.tokenCopied()).toBe(false);
    expect(getSelection()?.toString()).toBe(secret);
  });
  it('copies the selected text on a plain HTTP page, where browsers offer no clipboard', async () => {
    api(true); vi.stubGlobal('navigator', { userAgent: 'Mozilla/5.0', clipboard: undefined });
    const selected: string[] = [];
    Object.defineProperty(document, 'execCommand', { configurable: true, value: (command: string) => { selected.push(`${command}:${getSelection()?.toString()}`); return true; } });
    try {
      const fixture = await render(AiAssistantComponent), root = rootOf(fixture);
      await createThroughDialog(fixture);
      root.querySelector<HTMLButtonElement>('#mcp-token-copy')!.click(); await settle(fixture);
      expect(selected).toEqual([`copy:${secret}`]); expect(fixture.componentInstance.tokenCopied()).toBe(true);
      expect(root.querySelector('[aria-labelledby="mcp-token-label"] [role=alert]')).toBeNull();
    } finally { Reflect.deleteProperty(document, 'execCommand'); }
  });
  it('revokes a token after confirmation and moves focus to a control that still exists', async () => {
    const mock = api(true), fixture = await render(AiAssistantComponent), root = rootOf(fixture);
    const ask = vi.spyOn(TestBed.inject(ConfirmService), 'ask').mockResolvedValueOnce(false).mockResolvedValueOnce(true);
    const revoke = root.querySelector<HTMLButtonElement>('button[aria-label="Revoke Laptop"]')!;
    revoke.click(); await settle(fixture); expect(calls(mock, 'DELETE')).toHaveLength(0);
    revoke.click(); await settle(fixture);
    expect(ask).toHaveBeenCalledTimes(2); expect(calls(mock, 'DELETE').map(([path]) => path)).toEqual(['/api/v1/api-tokens/7']);
    expect(tokenRows(root)).toContain('No tokens yet.'); expect(document.activeElement).toBe(root.querySelector('#mcp-create'));
  });
  it('labels an mcp token on the account page, whose own dialog offers read and write only', async () => {
    mockFetch(path => path.startsWith('/api-tokens') ? Response.json(pageOf([mcpToken, scriptToken, { ...mcpToken, id: 5, scopes: ['mcp', 'mcp_propose'] }])) : path === '/auth/passkeys' ? Response.json([]) : undefined);
    const fixture = await render(AccountComponent), root = rootOf(fixture);
    expect([...root.querySelectorAll('tbody .chips')].map(chips => chips.textContent)).toEqual(['AI assistant', 'Read', 'AI assistantPropose changes']);
    fixture.componentInstance.openToken(); await settle(fixture);
    expect([...root.querySelectorAll('.scopes .option strong')].map(option => option.textContent)).toEqual(['Read', 'Write']);
  });
});

describe('AI assistant access', () => {
  it('is in the navigation next to Settings for administrators only', () => {
    const paths = navigationFor('admin').map(entry => entry.path);
    expect(paths.indexOf('/settings') - paths.indexOf('/ai-assistant')).toBe(1);
    for (const role of ['operator', 'viewer', null] as const) expect(navigationFor(role).some(entry => entry.path === '/ai-assistant')).toBe(false);
  });
  it.each([['admin', '/ai-assistant'], ['operator', '/dashboard'], ['viewer', '/dashboard']] as const)('opens /ai-assistant as %s at %s', async (role, url) => {
    const mock = api(false); TestBed.configureTestingModule({ providers: [provideRouter(routes)] });
    TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
    const harness = await RouterTestingHarness.create('/ai-assistant'); await harness.fixture.whenStable(); harness.detectChanges();
    expect(TestBed.inject(Router).url).toBe(url); expect(harness.routeNativeElement?.querySelector('app-ai-assistant') !== null).toBe(role === 'admin');
    expect(mock.mock.calls.some(([path]) => JSON.stringify(path).includes('/api-tokens'))).toBe(false);
  });
});
