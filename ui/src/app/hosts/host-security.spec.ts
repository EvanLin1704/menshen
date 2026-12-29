import { beforeEach as setEnglishBeforeEach, afterEach as clearEnglishAfterEach } from 'vitest';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { By } from '@angular/platform-browser';
import { certificateFixture, pageOf, proxyFixture, redirectFixture, render, settingsFixture } from './testing';
import { HostFormComponent } from './host-form';
import { WafExclusionsComponent } from '../security/waf-exclusions';
import { applyFixture, fetchUrl, securityFetch, stamp } from '../security/testing';
import { answerConfirm, mountConfirm } from '../ui/confirm/confirm.testing';

const exclusionFixture = { id: 3, proxyHostId: 1, kind: 'rule_name', value: 'crowdsecurity/test-rule', note: 'False positive', createdAt: stamp };
afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks(); });
describe('Host security forms', () => {
  it.each(['proxy', 'redirection', '404'] as const)('preserves complete %s security fields and validates CSP/countries', async kind => {
    const mock = securityFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: kind === 'proxy' ? proxyFixture : redirectFixture, apply: applyFixture }) : undefined);
    const fixture = await render(HostFormComponent, kind, '1'); const page = fixture.componentInstance;
    page.form.patchValue({ wafMode: 'block', headerPreset: 'custom', customCsp: 'default-src https:', geoMode: 'deny', geoCountries: ['TW', 'US'] });
    expect(page.form.valid).toBe(true); page.form.controls.customCsp.setValue("default-src 'self'"); expect(page.form.invalid).toBe(true);
    page.form.controls.customCsp.setValue('default-src https:'); page.form.controls.geoCountries.setValue(['ZZ']); expect(page.form.invalid).toBe(true);
    page.form.controls.geoCountries.setValue(['TW', 'TW']); expect(page.form.invalid).toBe(true); page.form.controls.geoCountries.setValue(['TW']);
    const body = page.schema.parse(page.form.getRawValue()) as Record<string, unknown>;
    expect(body).toMatchObject({ wafMode: 'block', headerPreset: 'custom', customCsp: 'default-src https:', geoMode: 'deny', geoCountries: ['TW'] });
    if (kind === 'proxy') { page.form.patchValue({ forwardAuthUrl: 'https://auth.example.test/check', rateLimitPreset: 'strict', wafBodyInspection: false }); await page.save(); const saved: unknown = JSON.parse(mock.mock.calls.find(([, init]) => init?.method === 'PATCH')![1]!.body as string); expect(saved).toMatchObject({ rateLimitPreset: 'strict', forwardAuthUrl: 'https://auth.example.test/check', wafBodyInspection: false, proxyProtocolOut: false }); }
    else { expect(body).not.toHaveProperty('proxyProtocolOut'); expect((fixture.nativeElement as HTMLElement).querySelector('#waf-remediation')).toBeNull(); }
  });
  it('offers captcha only when settings report it configured', async () => {
    securityFetch(); const fixture = await render(HostFormComponent, 'proxy', '1'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector<HTMLOptionElement>('#waf-remediation option[value=captcha]')?.disabled).toBe(true); expect(root.textContent).toContain('Captcha requires configured keys');
    page.form.controls.wafRemediation.setValue('captcha'); expect(page.securityWarning()).toContain('not configured'); page.captchaConfigured.set(true); fixture.detectChanges(); expect(root.querySelector<HTMLOptionElement>('#waf-remediation option[value=captcha]')?.disabled).toBe(false);
  });
  it('loads configured captcha state from settings without returning a secret', async () => {
    securityFetch(path => path === '/settings' ? Response.json({ ...settingsFixture, security: { ...settingsFixture.security, captcha: { provider: 'turnstile', siteKey: 'site' } } }) : undefined);
    const fixture = await render(HostFormComponent); expect(fixture.componentInstance.captchaConfigured()).toBe(true);
  });
  it('shows conditional CSP and HSTS preload, keeps PROXY protocol false, and filters certificate kinds', async () => {
    securityFetch(path => path.startsWith('/certificates') ? Response.json(pageOf([certificateFixture, { ...certificateFixture, id: 2, kind: 'client_ca' }])) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    expect(root.querySelector('#custom-csp')).toBeNull(); expect(root.textContent).not.toContain('HSTS preload'); expect(root.textContent).not.toContain('PROXY protocol');
    page.form.patchValue({ headerPreset: 'custom', hstsEnabled: true, hstsSubdomains: true, hstsPreload: true }); fixture.detectChanges(); expect(root.querySelector('#custom-csp')).not.toBeNull(); expect(root.textContent).toContain('HSTS preload');
    page.form.patchValue({ headerPreset: 'strict', customCsp: 'default-src https:', hstsSubdomains: false }); fixture.detectChanges();
    expect(page.schema.parse(page.form.getRawValue())).toMatchObject({ customCsp: '', hstsPreload: false, proxyProtocolOut: false });
    expect(page.matchingCertificates().map(item => item.id)).toEqual([1]); expect(page.clientCas().map(item => item.id)).toEqual([2]);
    expect(root.querySelector('#geo-countries')).toBeNull(); page.form.patchValue({ geoMode: 'allow' }); fixture.detectChanges();
    expect(root.querySelectorAll('#geo-countries input[type=checkbox]')).toHaveLength(249);
  });
  it('populates a nullable forward-auth URL and preserves existing nondefault security fields', async () => {
    securityFetch(path => path === '/proxy-hosts/1' ? Response.json({ ...proxyFixture, wafMode: 'detect', rateLimitPreset: 'standard', forwardAuthUrl: null, geoCountries: ['TW'] }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1'); const page = fixture.componentInstance;
    expect(page.form.controls.forwardAuthUrl.value).toBe(''); expect(page.schema.parse(page.form.getRawValue())).toMatchObject({ wafMode: 'detect', rateLimitPreset: 'standard', forwardAuthUrl: null, geoCountries: ['TW'] });
    page.form.controls.forwardAuthUrl.setValue('file:///etc/passwd'); expect(page.form.invalid).toBe(true);
  });
  it('keeps streams unchanged', async () => {
    securityFetch(); const fixture = await render(HostFormComponent, 'streams', '1'); expect((fixture.nativeElement as HTMLElement).querySelector('#waf-mode')).toBeNull(); expect(fixture.componentInstance.schema.parse(fixture.componentInstance.form.getRawValue())).not.toHaveProperty('wafMode');
  });
});

describe('Per-host WAF tuning (W3)', () => {
  const tuned = { ...proxyFixture, wafMode: 'block' as const, wafParanoiaLevel: 2, wafDisabledCategories: ['sqli' as const], wafAnomalyThreshold: 10 };
  const patchBody = (mock: ReturnType<typeof securityFetch>) => JSON.parse(mock.mock.calls.filter(([, init]) => init?.method === 'PATCH').at(-1)![1]!.body as string) as Record<string, unknown>;
  it('shows saved tuning and keeps it on an unrelated full-input save', async () => {
    const mock = securityFetch((path, init) => path === '/proxy-hosts/1' && init?.method === 'GET' ? Response.json(tuned) : init?.method === 'PATCH' ? Response.json({ item: tuned, apply: applyFixture }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    page.tab.set('security'); fixture.detectChanges();
    expect(root.querySelector<HTMLSelectElement>('#waf-paranoia')?.selectedOptions[0]?.textContent).toContain('Level 2');
    expect(root.querySelector<HTMLInputElement>('#waf-categories input[value=sqli]')?.checked).toBe(false);
    expect(root.querySelector<HTMLInputElement>('#waf-categories input[value=xss]')?.checked).toBe(true);
    expect(root.querySelector('.presets button[aria-pressed=true]')?.textContent).toBe('Relaxed (10)'); expect(root.querySelector('#waf-threshold')).toBeNull();
    expect(root.textContent).toContain('Not checked on this website: SQL injection.');
    page.form.controls.forwardPort.setValue(8080); page.form.markAsDirty(); await page.save();
    expect(patchBody(mock)).toMatchObject({ forwardPort: 8080, wafParanoiaLevel: 2, wafDisabledCategories: ['sqli'], wafAnomalyThreshold: 10 });
  });
  it('edits level, categories and threshold presets through the controls and saves them', async () => {
    const mock = securityFetch((_path, init) => init?.method === 'PATCH' ? Response.json({ item: tuned, apply: applyFixture }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    page.tab.set('security'); fixture.detectChanges();
    expect(root.querySelector('#waf-tuning')).toBeNull(); expect(root.textContent).toContain('Choose Detect or Block to fine-tune');
    page.form.controls.wafMode.setValue('detect'); fixture.detectChanges();
    const level = root.querySelector<HTMLSelectElement>('#waf-paranoia')!;
    expect(level.options[0]?.textContent).toBe('Follow the global level (level 1)'); expect(level.options).toHaveLength(5);
    level.value = level.options[1]!.value; level.dispatchEvent(new Event('change')); fixture.detectChanges();
    expect(page.form.controls.wafParanoiaLevel.value).toBe(1);
    for (const key of ['sqli', 'xss', 'sqli', 'java']) { root.querySelector<HTMLInputElement>(`#waf-categories input[value=${key}]`)!.click(); fixture.detectChanges(); }
    expect(page.form.controls.wafDisabledCategories.value).toEqual(['xss', 'java']);
    const preset = (label: string) => Array.from(root.querySelectorAll<HTMLButtonElement>('.presets button')).find(button => button.textContent === label)!;
    preset('Very relaxed (20)').click(); fixture.detectChanges(); expect(page.form.controls.wafAnomalyThreshold.value).toBe(20);
    preset('Custom').click(); fixture.detectChanges(); expect(root.querySelector('#waf-threshold')).not.toBeNull(); expect(page.form.controls.wafAnomalyThreshold.value).toBe(20);
    for (const bad of [2, 101, 7.5]) { page.form.controls.wafAnomalyThreshold.setValue(bad); expect(page.form.invalid).toBe(true); }
    page.form.controls.wafAnomalyThreshold.setValue(37); expect(page.form.valid).toBe(true);
    await page.save(); expect(patchBody(mock)).toMatchObject({ wafMode: 'detect', wafParanoiaLevel: 1, wafDisabledCategories: ['xss', 'java'], wafAnomalyThreshold: 37 });
    preset('Default (5)').click(); level.value = level.options[0]!.value; level.dispatchEvent(new Event('change')); fixture.detectChanges();
    expect(root.querySelector('#waf-threshold')).toBeNull();
    await page.save(); expect(patchBody(mock)).toMatchObject({ wafParanoiaLevel: null, wafAnomalyThreshold: null });
  });
  it('shows tuning read-only to operators who do not own the host', async () => {
    securityFetch(path => path === '/proxy-hosts/1' ? Response.json({ ...tuned, ownerUserId: 2 }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1', 'operator'); const page = fixture.componentInstance; const root = fixture.nativeElement as HTMLElement;
    page.tab.set('security'); fixture.detectChanges();
    expect(root.querySelector<HTMLSelectElement>('#waf-paranoia')?.disabled).toBe(true);
    const sqli = root.querySelector<HTMLInputElement>('#waf-categories input[value=sqli]')!; expect(sqli.disabled).toBe(true);
    page.toggleCategory('xss'); page.setThreshold(20);
    expect(page.form.controls.wafDisabledCategories.value).toEqual(['sqli']); expect(page.form.controls.wafAnomalyThreshold.value).toBe(10);
  });
  it('does not send proxy tuning fields for redirection hosts', async () => {
    securityFetch(); const fixture = await render(HostFormComponent, 'redirection', '1'); const page = fixture.componentInstance;
    page.form.controls.wafMode.setValue('block'); fixture.detectChanges();
    expect((fixture.nativeElement as HTMLElement).querySelector('#waf-tuning')).toBeNull();
    expect(page.schema.parse(page.form.getRawValue())).not.toHaveProperty('wafParanoiaLevel');
  });
});

describe('Per-host WAF exclusions', () => {
  it('searches rule names, validates variants and shows add/delete apply results', async () => {
    const mock = securityFetch((path, init) => path.endsWith('/waf-exclusions') && init?.method === 'POST' ? Response.json({ item: exclusionFixture, apply: { generationId: 4, status: 'rolled_back', error: 'Reload failed' } }) : init?.method === 'DELETE' ? Response.json({ item: null, apply: applyFixture }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1', 'operator'); const child = fixture.debugElement.query(By.directive(WafExclusionsComponent)).componentInstance as WafExclusionsComponent;
    child.form.patchValue({ kind: 'rule_id', value: '0942100', note: '' }); expect(child.form.invalid).toBe(true); child.form.patchValue({ kind: 'path', value: '/bad;path', note: '' }); expect(child.form.invalid).toBe(true);
    expect(child.editable()).toBe(true); await vi.waitFor(() => expect(child.rules(), child.ruleLoading.error()).toHaveLength(1)); child.query.set('no match'); expect(child.choices()).toHaveLength(0); child.query.set('test rule'); expect(child.choices()).toHaveLength(1);
    child.form.patchValue({ kind: 'rule_name', value: 'crowdsecurity/test-rule', note: 'False positive' }); await child.add(); fixture.detectChanges(); expect((fixture.nativeElement as HTMLElement).textContent).toContain('Reload failed'); expect(child.items()).toHaveLength(1);
    const confirmation = await mountConfirm(); await answerConfirm(confirmation, child.remove(child.items()[0]!)); fixture.detectChanges(); expect(child.items()).toHaveLength(0); expect(child.state.apply()?.status).toBe('applied');
    expect(mock.mock.calls.some(([url, init]) => fetchUrl(url).endsWith('/proxy-hosts/1/waf-exclusions/3') && init?.method === 'DELETE')).toBe(true);
  });
  it.each(['viewer', 'operator'] as const)('hides and guards exclusions for %s without parent ownership', async role => {
    const mock = securityFetch(path => path === '/proxy-hosts/1' ? Response.json({ ...proxyFixture, ownerUserId: 2 }) : undefined);
    const fixture = await render(HostFormComponent, 'proxy', '1', role); const child = fixture.debugElement.query(By.directive(WafExclusionsComponent)).componentInstance as WafExclusionsComponent;
    child.form.patchValue({ kind: 'rule_id', value: '942100', note: '' }); await child.add(); await child.remove({ ...exclusionFixture, kind: 'rule_name' });
    expect((fixture.nativeElement as HTMLElement).textContent).not.toContain('Add exclusion'); expect(mock.mock.calls.every(([, init]) => init?.method === 'GET')).toBe(true);
  });
});

setEnglishBeforeEach(() => localStorage.setItem('npc.language', 'en'));
clearEnglishAfterEach(() => localStorage.removeItem('npc.language'));
