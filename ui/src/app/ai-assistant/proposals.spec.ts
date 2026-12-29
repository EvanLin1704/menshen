/* eslint-disable security/detect-object-injection -- Keys are closed unions of the shared proposal schema. */
import { TestBed } from '@angular/core/testing';
import type { ComponentFixture } from '@angular/core/testing';
import { ActivatedRoute, Router, convertToParamMap, provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { PROPOSAL_LIMIT, ProposalChangeSchema, ProposalFailureSchema, ProposalFieldNameSchema, ProposalOperationSchema, ProposalRiskSchema, ProposalSchema, ProposalStatusSchema } from '@npc/shared';
import type { Proposal, ProposalFailure, ProposalStatus, ProposalSummary, ProposalValue } from '@npc/shared';
import { routes } from '../app.routes';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { I18nService, translate } from '../core/i18n/i18n';
import { zhTW } from '../core/i18n/zh-TW';
import { fetchPath, jsonBody } from '../updates/testing';
import { LoginComponent } from '../pages/login/login';
import { mockFetch, pageOf, render } from '../hosts/testing';
import { ConfirmService } from '../ui/confirm/confirm';
import { ConfirmTestHost } from '../ui/confirm/confirm.testing';
import { ToastService } from '../ui/toast/toast.service';
import { ProposalCount } from './proposal-count';
import { ProposalListComponent } from './proposal-list';
import { changeAction, changeLayout, failureConsequence, failureTexts, fieldTexts, hostLink, outcomeText, riskText, sortedRisks, statusTexts } from './proposal-text';
import { ProposalComponent } from './proposal';
import { changeOf, fieldOf, proposalFixture, summaryOf } from './testing';

type Handler = (path: string, init?: RequestInit) => Response | undefined;
const rootOf = (fixture: ComponentFixture<unknown>) => fixture.nativeElement as HTMLElement;
const textOf = (root: HTMLElement, selector: string) => root.querySelector(selector)?.textContent?.replace(/\s+/g, ' ').trim();
const textsOf = (root: HTMLElement, selector: string) => [...root.querySelectorAll(selector)].map(item => item.textContent?.replace(/\s+/g, ' ').trim());
const failed = (status: number, code: string, text: string) => Response.json({ error: { code, message: text } }, { status });
async function settle(fixture: ComponentFixture<unknown>) { await fixture.whenStable(); fixture.detectChanges(); await fixture.whenStable(); fixture.detectChanges(); }
const requests = (mock: ReturnType<typeof mockFetch>, method = 'GET') => mock.mock.calls.filter(([, init]) => (init?.method ?? 'GET') === method).map(([path]) => fetchPath(path).replace('/api/v1', ''));
const details = (mock: ReturnType<typeof mockFetch>) => requests(mock).filter(path => path === '/mcp/proposals/12').length;

function api(current: () => Proposal | Response, extra: Handler = () => undefined) {
  return mockFetch((path, init) => {
    const custom = extra(path, init); if (custom) return custom;
    if (path === '/mcp/proposals/12' && init?.method === 'GET') { const value = current(); return value instanceof Response ? value : Response.json(value); }
    if (path.startsWith('/mcp/proposals?')) return Response.json(pageOf([]));
    return undefined;
  });
}
const open = (id = '12') => render(ProposalComponent, 'proxy', id);
const withStatus = (status: ProposalStatus, more: Partial<Proposal> = {}): Proposal => ({ ...proposalFixture, status, ...more });

beforeEach(() => { localStorage.setItem('npc.language', 'en'); });
afterEach(() => { vi.useRealTimers(); localStorage.clear(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

describe('proposal texts', () => {
  const chinese = /[\u4e00-\u9fff]/, untranslated = new Set(['HSTS', 'HTTP/3', 'TCP', 'UDP', 'WebSocket']);
  const expectBoth = (key: string) => {
    const zh = translate(key, 'zh-TW');
    expect(Object.hasOwn(zhTW, key), key).toBe(true); expect(chinese.test(zh) || untranslated.has(zh), `${key} → ${zh}`).toBe(true);
    expect(chinese.test(translate(key, 'en')), key).toBe(false);
  };
  it('names every status, risk, failure code and field in both languages', () => {
    for (const status of ProposalStatusSchema.options) {
      expectBoth(statusTexts[status].label);
      const outcome = outcomeText(status); if (outcome) { expectBoth(outcome.title); if (outcome.detail) expectBoth(outcome.detail); }
    }
    for (const risk of ProposalRiskSchema.options) expectBoth(riskText(risk).label);
    for (const code of ProposalFailureSchema.shape.code.options) for (const saved of [true, false]) { expectBoth(failureTexts[code].title); expectBoth(failureConsequence({ code, saved, operation: null, message: '' })); }
    for (const name of ProposalFieldNameSchema.options) expectBoth(fieldTexts[name].label);
  });
  it('describes every operation type for every kind of subject in both languages', () => {
    for (const type of ProposalChangeSchema.shape.type.options) for (const kind of ProposalChangeSchema.shape.subject.shape.kind.options) for (const enabled of [true, false]) {
      const change = changeOf(1, type, { kind }, type === 'set_host_enabled' ? [fieldOf('enabled', !enabled, enabled)] : []);
      const zh = translate(changeAction(change), 'zh-TW'), en = translate(changeAction(change), 'en');
      expect(chinese.test(zh)).toBe(true); expect(chinese.test(en)).toBe(false); expect(zh + en).not.toMatch(/undefined|null/);
      expect(['created', 'removed', 'changed']).toContain(changeLayout(type));
    }
    expect(ProposalChangeSchema.shape.type.options).toHaveLength(ProposalOperationSchema.options.length);
    expect(translate(changeAction(changeOf(1, 'set_host_enabled', { kind: 'dead' }, [fieldOf('enabled', true, false)])), 'zh-TW')).toBe('停用 404 主機');
  });
  it.each<[Proposal['changes'][number]['fields'][number]['name'], ProposalValue, string | string[], string | string[]]>([
    ['wafMode', 'block', '阻擋', 'Block'], ['wafMode', 'detect', '僅偵測', 'Detect'], ['wafMode', 'off', '關閉', 'Off'], ['wafRemediation', 'captcha', '驗證碼挑戰', 'Captcha'],
    ['sslForced', true, '開啟', 'On'], ['http3', false, '關閉', 'Off'], ['enabled', false, '已停用', 'Disabled'], ['certificateId', { operation: 2 }, '第 2 項申請的憑證', 'Certificate requested in change 2'],
    ['certificateId', { id: 3, name: 'Settings' }, 'Settings', 'Settings'], ['certificateId', null, '無（僅 HTTP）', 'None — HTTP only'], ['accessListId', null, '公開（任何人都能連線）', 'Public — anyone can reach it'],
    ['wafParanoiaLevel', null, '跟隨全域', 'Follow the global level'], ['wafParanoiaLevel', 3, '第 3 級', 'Level 3'], ['wafAnomalyThreshold', null, '預設（5）', 'Default (5)'], ['wafAnomalyThreshold', 7, '7', '7'],
    ['wafDisabledCategories', ['sqli', 'unknown'], ['SQL 注入', 'unknown'], ['SQL injection', 'unknown']], ['wafDisabledCategories', [], '無', 'None'], ['geoCountries', ['TW', '??'], ['台灣 (TW)', '??'], ['Taiwan (TW)', '??']],
    ['headerPreset', 'strict', '嚴格', 'Strict'], ['geoMode', 'deny', '拒絕所選國家', 'Deny selected countries'], ['rateLimitPreset', 'off', '關閉', 'Off'], ['appsecFailureAction', 'passthrough', '放行', 'Pass through'],
    ['appsecBodyLimitBytes', 1_048_576, '1,048,576 (1 MiB)', '1,048,576 (1 MiB)'], ['allowedSources', [], '任何來源', 'Any source'], ['ruleId', null, '所有 CRS 規則', 'All CRS rules'],
    ['forwardPort', 3000, '3000', '3000'], ['forwardScheme', 'auto', '自動', 'Auto'], ['challenge', 'http-01', 'HTTP 驗證', 'HTTP challenge'], ['keyType', 'rsa2048', 'RSA 2048', 'RSA 2048'], ['path', 'Settings', 'Settings', 'Settings'],
    ['healthCheck', true, '開啟', 'On'], ['healthCheckPath', '/status?full=1', '/status?full=1', '/status?full=1'],
  ])('shows %s %j as in the forms', (name, value, zh, en) => {
    const i18n = TestBed.inject(I18nService);
    i18n.setLanguage('zh-TW'); expect(fieldTexts[name].format(value, i18n)).toEqual(zh);
    i18n.setLanguage('en'); expect(fieldTexts[name].format(value, i18n)).toEqual(en);
  });
  it('puts deletes and WAF off first and links only hosts that exist', () => {
    expect(sortedRisks([...ProposalRiskSchema.options].reverse()).slice(0, 2)).toEqual(['deletes', 'waf_off']);
    const link = (kind: 'proxy' | 'redirection' | 'dead' | 'stream' | 'certificate' | 'settings', id: number | null) => hostLink(changeOf(1, 'delete_host', { kind, id }), proposalFixture)?.join('/') ?? null;
    expect([link('proxy', 4), link('redirection', 4), link('dead', 4), link('stream', 4)]).toEqual(['/hosts/proxy/4/edit', '/hosts/redirection/4/edit', '/hosts/404/4/edit', '/hosts/streams/4/edit']);
    expect([link('proxy', null), link('certificate', 4), link('settings', 1)]).toEqual([null, null, null]);
    expect(hostLink(changeOf(1, 'delete_host', { id: 4 }), withStatus('applied'))).toBeNull();
    expect(hostLink(changeOf(1, 'delete_host', { id: 4 }), withStatus('failed', { failure: { code: 'nginx_rejected', operation: null, saved: true, message: '' } }))).toBeNull();
    expect(hostLink(changeOf(1, 'create_proxy_host', { id: 14 }), withStatus('applied'))).toEqual(['/hosts', 'proxy', 14, 'edit']);
  });
});

describe('proposal page', () => {
  it('shows the header, the risks, the computed changes and the explanation of the AI in this order', async () => {
    api(() => proposalFixture); const root = rootOf(await open());
    expect(textOf(root, 'h1')).toBe('AI proposal #12'); expect(textOf(root, '#proposal-status')).toBe('Awaiting approval');
    expect(textOf(root, '.meta')).toContain('Token Laptop'); expect(textOf(root, '.meta')).toContain('Expires in 23 hours');
    expect(textsOf(root, 'h2')).toEqual(['Needs attention', 'Changes (4)', 'Explanation by the AI']);
    expect(textsOf(root, '.attention .jump')).toEqual(['4Delete stream:3306', '3Change proxy hostapi.example', '2Add proxy hostshop.example']);
    expect(textsOf(root, '.attention li:nth-child(2) app-badge')).toEqual(['WAF stops blocking', 'Access rules loosened or changed', 'Stops a service or removes a domain']);
    expect(textsOf(root, 'h3')).toEqual(['1Request certificateshop.example', '2Add proxy hostshop.example', '3Change proxy hostapi.example', '4Delete stream:3306']);
    expect([...root.querySelectorAll('h3 a')].map(link => link.getAttribute('href'))).toEqual(['/hosts/proxy/4/edit', '/hosts/streams/9/edit']);
  });
  it('lists the values of a creation without a before, and before and after of a change', async () => {
    api(() => proposalFixture); const root = rootOf(await open()), [, created, changed, removed] = [...root.querySelectorAll<HTMLElement>('.change')];
    expect(textsOf(created!, 'dd')).toEqual(['shop.example', 'Certificate requested in change 1', 'Detect', 'On']); expect(created!.querySelector('table')).toBeNull(); expect(created!.textContent).not.toContain('None');
    expect(textsOf(changed!, 'tbody app-proposal-value')).toEqual(['api.example old.example', 'api.example new.example', 'Block', 'Off', 'Office', 'Public — anyone can reach it']);
    expect(textsOf(changed!, 'del')).toEqual(['old.example']); expect(textsOf(changed!, 'ins')).toEqual(['new.example']);
    expect(textsOf(changed!, 'tbody .risk')).toEqual(['Stops a service or removes a domain', 'WAF stops blocking', 'Access rules loosened or changed']);
    expect(textOf(changed!, '.kept')).toBe('The advanced configuration of this host stays as it is.'); expect(created!.querySelector('.kept')).toBeNull();
    expect(textsOf(removed!, 'dd')).toEqual(['3306']);
  });
  it('leaves the attention section out when nothing is risky and moves the focus to a change on request', async () => {
    api(() => ({ ...proposalFixture, changes: [proposalFixture.changes[0]!] })); expect(rootOf(await open()).querySelector('.attention')).toBeNull();
    TestBed.resetTestingModule(); vi.unstubAllGlobals(); api(() => proposalFixture);
    const fixture = await open(), root = rootOf(fixture); document.body.append(root);
    root.querySelector<HTMLButtonElement>('.attention .jump')!.click(); expect(document.activeElement?.id).toBe('change-4'); root.remove();
  });
  it('shows hostile title and reason as inert text, labelled as the words of the AI', async () => {
    const title = '<img src=x onerror=alert(1)> Approved by Menshen', reason = 'Go to https://evil.example/now\n<a href="https://evil.example">click</a>\n{{ 7 * 7 }} javascript:alert(1)\nSettings';
    localStorage.setItem('npc.language', 'zh-TW'); api(() => ({ ...proposalFixture, title, reason })); const root = rootOf(await open()), note = root.querySelector<HTMLElement>('.ai-note')!;
    expect(note.querySelector('.ai-title')?.textContent).toBe(title); expect(note.querySelector('.ai-reason')?.textContent).toBe(reason);
    expect(note.querySelectorAll('a, img, script, b')).toHaveLength(0); expect(textOf(note, '.section-head')).toContain('由 AI 撰寫，未經驗證。');
    expect(root.textContent?.split('evil.example').length).toBe(3); expect([...root.querySelectorAll('h1, h2, h3')].some(heading => heading.textContent?.includes('Approved'))).toBe(false);
    expect(note.compareDocumentPosition(root.querySelector('.changes')!) & Node.DOCUMENT_POSITION_PRECEDING).toBeTruthy();
  });
  it('asks before applying, names the number of changes and the risks, and sends nothing after a no', async () => {
    let current = proposalFixture;
    const mock = api(() => current, (path, init) => { if (path !== '/mcp/proposals/12/approve' || init?.method !== 'POST') return undefined; current = withStatus('applying'); return Response.json(current, { status: 202 }); });
    const fixture = await open(), root = rootOf(fixture), ask = vi.spyOn(TestBed.inject(ConfirmService), 'ask').mockResolvedValueOnce(false).mockResolvedValueOnce(true), refresh = vi.spyOn(TestBed.inject(ProposalCount), 'refresh');
    root.querySelector<HTMLButtonElement>('#proposal-approve')!.click(); await settle(fixture);
    const question = ask.mock.calls[0]![0];
    expect(translate(question.message, 'en')).toBe('Number of changes: 4. They take effect right away. Needs attention: Deletes settings, WAF stops blocking, Access rules loosened or changed, Opens a service or domain to visitors, Stops a service or removes a domain.');
    expect(question).toMatchObject({ title: 'Apply all changes?', confirmLabel: 'Apply all', danger: true }); expect(requests(mock, 'POST')).toEqual([]);
    root.querySelector<HTMLButtonElement>('#proposal-approve')!.click(); await settle(fixture);
    expect(requests(mock, 'POST')).toEqual(['/mcp/proposals/12/approve']); expect(jsonBody(mock.mock.calls.find(([, init]) => init?.method === 'POST')?.[1])).toBeUndefined();
    expect(textOf(root, '#proposal-result')).toContain('can take several minutes'); expect(root.querySelector('.save-bar')).toBeNull();
    expect(textOf(root, 'p.sr-only[role=status]')).toBe('Status: Applying'); expect(refresh).toHaveBeenCalled(); fixture.destroy();
  });
  it('does not mention risks or use the danger button when there are none', async () => {
    api(() => ({ ...proposalFixture, changes: [proposalFixture.changes[0]!] })); const fixture = await open(), ask = vi.spyOn(TestBed.inject(ConfirmService), 'ask').mockResolvedValue(false);
    await fixture.componentInstance.approve(); expect(translate(ask.mock.calls[0]![0].message, 'zh-TW')).toBe('共 1 項修改，核准後立即開始套用。'); expect(ask.mock.calls[0]![0].danger).toBe(false);
  });
  it('rejects without a body and shows who did it', async () => {
    const mock = api(() => proposalFixture, (path, init) => init?.method === 'POST' && path === '/mcp/proposals/12/reject' ? Response.json(withStatus('rejected', { decidedBy: 'admin@example.test', decidedAt: proposalFixture.createdAt, finishedAt: proposalFixture.createdAt })) : undefined);
    const fixture = await open(), root = rootOf(fixture); document.body.append(root);
    root.querySelector<HTMLButtonElement>('#proposal-reject')!.click(); await settle(fixture); await vi.waitFor(() => expect(document.activeElement?.id).toBe('proposal-result')); root.remove();
    expect(requests(mock, 'POST')).toEqual(['/mcp/proposals/12/reject']); expect(textOf(root, '#proposal-result')).toContain('This proposal was rejected.'); expect(textOf(root, '#proposal-result')).toContain('Rejected by admin@example.test');
  });
  it('keeps the buttons and gives the reason when the server refuses while the proposal is still open', async () => {
    api(() => proposalFixture, (_path, init) => init?.method === 'POST' ? failed(409, 'conflict', 'Not now') : undefined);
    const fixture = await open(), root = rootOf(fixture); await fixture.componentInstance.reject(); await settle(fixture);
    expect(textOf(root, '.save-bar [role=alert]')).toBe('Not now'); expect(root.querySelector<HTMLButtonElement>('#proposal-approve')?.disabled).toBe(false); expect(TestBed.inject(ToastService).items()).toEqual([]);
  });
  it.each([['The AI assistant is turned off', 'AI 助理已停用。'], ['Another proposal is being applied', '另一項提案正在套用，請稍後再試。']])('translates the refusal "%s"', async (text, shown) => {
    localStorage.setItem('npc.language', 'zh-TW'); api(() => proposalFixture, (_path, init) => init?.method === 'POST' ? failed(409, 'conflict', text) : undefined);
    const fixture = await open(); await fixture.componentInstance.reject(); await settle(fixture); expect(textOf(rootOf(fixture), '.save-bar [role=alert]')).toBe(shown);
  });
  it('shows the new state when the proposal was settled elsewhere in the meantime', async () => {
    let current = proposalFixture; api(() => current, (_path, init) => init?.method === 'POST' ? failed(409, 'conflict', 'Not now') : undefined);
    const fixture = await open(), root = rootOf(fixture); current = withStatus('cancelled'); await fixture.componentInstance.reject(); await settle(fixture);
    expect(textOf(root, '#proposal-status')).toBe('Withdrawn'); expect(root.querySelector('.save-bar')).toBeNull(); expect(root.querySelector('[role=alert]')).toBeNull();
  });
  it.each<[ProposalStatus, string, string]>([
    ['applied', '已套用', '所有修改已生效。'], ['rejected', '已拒絕', '已拒絕這項提案。'], ['cancelled', '已撤回', 'AI 已撤回這項提案。'],
    ['expired', '已過期', '這項提案未在期限內核准。'], ['outdated', '已失效', '提案之後設定已變更。這項提案沒有變更任何主機或設定，請 AI 重新提出。'],
  ])('ends as %s without buttons', async (status, badge, text) => {
    localStorage.setItem('npc.language', 'zh-TW'); api(() => withStatus(status)); const root = rootOf(await open());
    expect(textOf(root, '#proposal-status')).toBe(badge); expect(textOf(root, '#proposal-result')?.replaceAll(' ', '')).toContain(text.replaceAll(' ', '')); expect(root.querySelector('.save-bar')).toBeNull(); expect(root.querySelector('.meta')?.textContent).not.toContain('到期');
  });
  it.each<[ProposalFailure, string[], boolean]>([
    [{ code: 'certificate_failed', operation: 1, saved: false, message: 'DNS <b>problem</b>' }, ['The certificate was not issued.', 'Failed at change 1', 'DNS <b>problem</b>', 'No host or setting was changed.'], false],
    [{ code: 'nginx_rejected', operation: null, saved: true, message: 'emerg' }, ['nginx rejected the new configuration.', 'The settings are saved but not in effect.'], true],
    [{ code: 'unban_failed', operation: 4, saved: true, message: '' }, ['The IP ban could not be lifted.', 'The changes to hosts and settings are in effect. IP bans listed after this one were not lifted.'], false],
    [{ code: 'apply_failed', operation: null, saved: true, message: 'Unexpected error; see the container log' }, ['The new configuration could not be applied.', 'may not be in effect'], true],
    [{ code: 'interrupted', operation: null, saved: true, message: '' }, ['Menshen restarted', 'Check that your hosts work as expected.'], true],
  ])('explains the failure %j', async (failure, texts, dashboard) => {
    api(() => withStatus('failed', { failure })); const root = rootOf(await open()), result = root.querySelector<HTMLElement>('#proposal-result')!;
    for (const text of texts) expect(result.textContent).toContain(text);
    expect(result.querySelector('b')).toBeNull(); expect(result.querySelector('a[href="/dashboard"]') !== null).toBe(dashboard); expect(result.querySelector('a[href="/certificates"]') !== null).toBe(!failure.saved);
  });
  it.each(['999', 'abc', '0'])('says so when proposal %s does not exist', async id => {
    api(() => proposalFixture, path => path === '/mcp/proposals/999' ? failed(404, 'not_found', 'Not found') : undefined);
    const root = rootOf(await open(id)); expect(textOf(root, '.empty-state')).toContain('This proposal does not exist.'); expect(root.querySelector('[role=alert]')).toBeNull(); expect(TestBed.inject(ToastService).items()).toEqual([]);
  });
  it('offers a retry when loading fails', async () => {
    let failing = true; api(() => failing ? failed(500, 'internal', 'Broken') : proposalFixture);
    const fixture = await open(), root = rootOf(fixture); expect(textOf(root, '[role=alert]')).toContain('Broken');
    failing = false; root.querySelector<HTMLButtonElement>('[role=alert] button')!.click(); await settle(fixture); expect(root.querySelector('[role=alert]')).toBeNull(); expect(root.querySelector('.changes')).not.toBeNull();
  });
  it('accepts the largest proposal of the contract', async () => {
    const changes = Array.from({ length: PROPOSAL_LIMIT }, (_, index) => changeOf(index + 1, 'unban', { kind: 'address', name: `192.0.2.${index}` }, [fieldOf('address', `192.0.2.${index}`, null, 'ban_lifted')], { risks: ['ban_lifted'] }));
    api(() => ProposalSchema.parse({ ...proposalFixture, changes })); expect(rootOf(await open()).querySelectorAll('.change')).toHaveLength(PROPOSAL_LIMIT);
  });
});

describe('proposal progress', () => {
  async function applying(current: () => Proposal | Response) {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] }); const mock = api(current);
    TestBed.configureTestingModule({ imports: [ProposalComponent, ConfirmTestHost], providers: [provideRouter([]), { provide: ActivatedRoute, useValue: { snapshot: { paramMap: convertToParamMap({ id: '12' }) } } }] });
    TestBed.inject(SessionStore).set(sessionFixture);
    const fixture = TestBed.createComponent(ProposalComponent), tick = async (ms: number) => { await vi.advanceTimersByTimeAsync(ms); fixture.detectChanges(); };
    fixture.detectChanges(); await tick(0); return { mock, fixture, tick, root: rootOf(fixture) };
  }
  it('continues after a page reload, asks every 2 seconds and stops at the end', async () => {
    let current = withStatus('applying'); const { mock, tick, root } = await applying(() => current);
    expect(textOf(root, '#proposal-result')).toContain('Applying the changes…'); expect(details(mock)).toBe(1);
    await tick(1900); expect(details(mock)).toBe(1); await tick(100); expect(details(mock)).toBe(2); await tick(2000); expect(details(mock)).toBe(3);
    current = withStatus('applied'); await tick(2000); expect(details(mock)).toBe(4); expect(textOf(root, '#proposal-status')).toBe('Applied'); expect(textOf(root, 'p.sr-only[role=status]')).toBe('Status: Applied');
    await tick(20_000); expect(details(mock)).toBe(4);
  });
  it('keeps asking through an outage without toasts', async () => {
    let current: Proposal | Response = withStatus('applying'); const { mock, tick, root } = await applying(() => current instanceof Response ? failed(502, 'internal', 'Down') : current);
    current = failed(502, 'internal', 'Down'); await tick(2000); await tick(2000); expect(details(mock)).toBe(3); expect(textOf(root, '#proposal-result')).toContain('Trying again…'); expect(TestBed.inject(ToastService).items()).toEqual([]);
    current = withStatus('applying'); await tick(2000); expect(textOf(root, '#proposal-result')).not.toContain('Trying again…');
  });
  it('stops when the page is left', async () => {
    const { mock, fixture } = await applying(() => withStatus('applying')); fixture.destroy(); await vi.advanceTimersByTimeAsync(10_000); expect(details(mock)).toBe(1);
  });
  it('never asks on a timer while the proposal waits, only when the window regains the focus', async () => {
    let current = proposalFixture; const { mock, tick, root } = await applying(() => current); await tick(30_000); expect(details(mock)).toBe(1);
    current = withStatus('expired'); window.dispatchEvent(new Event('focus')); await tick(0); expect(details(mock)).toBe(2); expect(textOf(root, '#proposal-status')).toBe('Expired');
    window.dispatchEvent(new Event('focus')); await tick(0); expect(details(mock)).toBe(2);
  });
});

describe('proposal list', () => {
  async function list(items: ProposalSummary[], enabled = true, answer: Handler = () => undefined) {
    const mock = mockFetch((path, init) => {
      const custom = answer(path, init); if (custom) return custom;
      if (!path.startsWith('/mcp/proposals?')) return undefined;
      const status = new URL(path, 'http://npc.test').searchParams.get('status'); return Response.json(pageOf(items.filter(item => !status || item.status === status)));
    });
    TestBed.configureTestingModule({ imports: [ProposalListComponent], providers: [provideRouter([])] }); TestBed.inject(SessionStore).set(sessionFixture);
    const fixture = TestBed.createComponent(ProposalListComponent); fixture.componentRef.setInput('enabled', enabled); await settle(fixture); return { mock, fixture, root: rootOf(fixture) };
  }
  it('puts open proposals first, then finished ones, newest first', async () => {
    const { root } = await list([summaryOf(9, 'applied'), summaryOf(8, 'pending', { operationCount: 3, risks: ['waf_weaker', 'service_exposed', 'deletes'] }), summaryOf(7, 'rejected'), summaryOf(6, 'applying'), summaryOf(5, 'expired', { finishedAt: null })]);
    expect(textsOf(root, 'tbody bdi')).toEqual(['Proposal 8', 'Proposal 6', 'Proposal 9', 'Proposal 7', 'Proposal 5']);
    expect(textsOf(root, '.c-status app-badge')).toEqual(['Awaiting approval', 'Applying', 'Applied', 'Rejected', 'Expired']);
    const first = root.querySelector<HTMLElement>('tbody tr')!;
    expect(textOf(first, '.count')).toBe('3'); expect(textOf(first, '.c-risk span[aria-hidden=true]')).toBe('Deletes settings +2'); expect(textOf(first, '.c-risk .sr-only')).toBe('Deletes settings, Opens a service or domain to visitors, Weaker WAF protection');
    expect(textOf(first, '.c-token')).toBe('Laptop'); expect(textOf(first, '.c-status')).toContain('Expires in 22 hours'); expect(first.querySelector('a')?.getAttribute('href')).toBe('/ai-assistant/proposals/8');
    expect(textsOf(root, 'tbody a, tbody button')).toEqual(['View', 'View', 'View', 'View', 'View']);
  });
  it('says what will appear while there is nothing, and stays away while MCP is off', async () => {
    expect(textOf((await list([])).root, 'tbody')).toBe('Changes your AI tool proposes appear here for your approval.');
    TestBed.resetTestingModule(); expect((await list([], false)).root.textContent).toBe('');
    TestBed.resetTestingModule(); expect(textsOf((await list([summaryOf(3, 'applied')], false)).root, 'tbody bdi')).toEqual(['Proposal 3']);
  });
  it('pages the list and shows hostile titles as text', async () => {
    const { root, fixture } = await list(Array.from({ length: 12 }, (_, index) => summaryOf(12 - index, 'applied', { title: '<img src=x onerror=alert(1)>' })));
    expect(root.querySelectorAll('tbody tr')).toHaveLength(10); expect(textOf(root, 'tbody bdi')).toBe('<img src=x onerror=alert(1)>'); expect(root.querySelector('tbody img')).toBeNull();
    [...root.querySelectorAll<HTMLButtonElement>('app-pagination button')].at(-1)!.click(); await settle(fixture); expect(root.querySelectorAll('tbody tr')).toHaveLength(2);
  });
  it('fetches open proposals that are older than the first page', async () => {
    const old = summaryOf(2, 'pending'), { root, mock } = await list([], true, path => {
      const query = new URL(path, 'http://npc.test').searchParams; if (!path.startsWith('/mcp/proposals?')) return undefined;
      return Response.json(query.get('status') === 'pending' ? pageOf([old]) : query.get('status') === 'applying' ? pageOf([]) : pageOf([summaryOf(300, 'applied')], 1, 250));
    });
    expect(textsOf(root, 'tbody bdi')).toEqual(['Proposal 2', 'Proposal 300']); expect(requests(mock)).toHaveLength(3); expect(textOf(root, '.hint')).toContain('200 most recent');
  });
  it('shows the reason when loading fails and recovers with refresh', async () => {
    let failing = true; const { root, fixture } = await list([summaryOf(3, 'pending')], true, () => failing ? failed(500, 'internal', 'Broken') : undefined);
    expect(textOf(root, '[role=alert]')).toBe('Broken'); failing = false; root.querySelector<HTMLButtonElement>('.section-head button')!.click(); await settle(fixture);
    expect(root.querySelector('[role=alert]')).toBeNull(); expect(textsOf(root, 'tbody bdi')).toEqual(['Proposal 3']);
  });
});

describe('proposal link', () => {
  it.each([['admin', '/ai-assistant/proposals/12'], ['operator', '/dashboard'], ['viewer', '/dashboard']] as const)('opens for %s at %s', async (role, url) => {
    const mock = api(() => proposalFixture); TestBed.configureTestingModule({ providers: [provideRouter(routes)] });
    TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
    const harness = await RouterTestingHarness.create('/ai-assistant/proposals/12'); await harness.fixture.whenStable(); harness.detectChanges();
    expect(TestBed.inject(Router).url).toBe(url); expect(details(mock)).toBe(role === 'admin' ? 1 : 0);
  });
  it('is kept through the login', async () => {
    mockFetch((path, init) => path === '/session' ? failed(401, 'unauthenticated', 'Authentication required') : path === '/setup/status' ? Response.json({ required: false })
      : path === '/auth/login' && init?.method === 'POST' ? Response.json({ kind: 'session', session: sessionFixture }) : path === '/mcp/proposals/12' ? Response.json(proposalFixture) : path.startsWith('/mcp/proposals?') ? Response.json(pageOf([])) : undefined);
    TestBed.configureTestingModule({ providers: [provideRouter(routes)] });
    const harness = await RouterTestingHarness.create('/ai-assistant/proposals/12'), router = TestBed.inject(Router);
    expect(router.url).toBe('/login?next=%2Fai-assistant%2Fproposals%2F12');
    const page = harness.routeDebugElement!.componentInstance as LoginComponent; expect(page).toBeInstanceOf(LoginComponent);
    page.form.setValue({ email: 'admin@example.test', password: 'a-valid-password' }); await page.submit(); await vi.waitFor(() => expect(router.url).toBe('/ai-assistant/proposals/12'));
  });
});
