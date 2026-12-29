import { TestBed } from '@angular/core/testing';
import { TitleStrategy, provideRouter } from '@angular/router';
import { RouterTestingHarness } from '@angular/router/testing';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { LoginComponent } from '../../pages/login/login';
import { SetupComponent } from '../../pages/setup/setup';
import { ShellComponent } from '../../shell/shell';
import { MetricsComponent } from '../../metrics/metrics';
import { BackupComponent } from '../../backup/backup';
import { AccountComponent } from '../../pages/account/account';
import { SessionStore } from '../api/session.store';
import { sessionFixture } from '../api/test-fixtures';
import { mockFetch, pageOf } from '../../hosts/testing';
import { metricsFixture } from '../../metrics/testing';
import { I18nService, message } from './i18n';
import { TranslatedTitleStrategy } from './title';

beforeEach(() => localStorage.clear());
afterEach(() => { localStorage.clear(); vi.restoreAllMocks(); vi.unstubAllGlobals(); });
async function render<T>(component: import('@angular/core').Type<T>) {
  TestBed.configureTestingModule({ imports: [component], providers: [provideRouter([])] });
  TestBed.inject(SessionStore).set(sessionFixture);
  const fixture = TestBed.createComponent(component); await fixture.whenStable(); fixture.detectChanges(); return fixture;
}
it('renders Chinese login labels, validation and document titles, then switches them live', async () => {
  TestBed.configureTestingModule({ providers: [provideRouter([{ path: 'login', component: LoginComponent, title: 'Sign in · Menshen' }, { path: 'security', component: ShellComponent, data: { title: message('Security settings · {title}', { title: message('Alerts') }) } }]), { provide: TitleStrategy, useClass: TranslatedTitleStrategy }] });
  const harness = await RouterTestingHarness.create('/login'); await harness.fixture.whenStable(); harness.detectChanges();
  expect(harness.routeNativeElement?.textContent).toContain('登入'); expect(harness.routeNativeElement?.textContent).toContain('電子郵件地址');
  expect(document.title).toBe('登入 · Menshen');
  TestBed.inject(I18nService).setLanguage('en'); await harness.fixture.whenStable(); harness.detectChanges();
  expect(harness.routeNativeElement?.textContent).toContain('Sign in'); expect(document.title).toBe('Sign in · Menshen');
  TestBed.inject(I18nService).setLanguage('zh-TW'); await harness.navigateByUrl('/security'); await harness.fixture.whenStable();
  expect(harness.routeNativeElement?.querySelector('h1')?.textContent).toBe('安全設定 · 告警'); expect(document.title).toBe('安全設定 · 告警 · Menshen');
  TestBed.inject(I18nService).setLanguage('en'); await harness.fixture.whenStable();
  expect(document.title).toBe('Security settings · Alerts · Menshen');
});
it('adds exactly one title suffix for route titles and data titles, retaining area/sub-page names', async () => {
  const titles = [
    ['hosts', 'Proxy hosts', '代理主機'], ['certificates', 'Certificates', '憑證'],
  ] as const;
  TestBed.configureTestingModule({ providers: [provideRouter([
    ...titles.map(([path, title]) => ({ path, component: LoginComponent, data: { title } })),
    { path: 'events', component: LoginComponent, data: { title: message('Notifications · {title}', { title: message('Events') }) } },
    { path: 'advisories', component: LoginComponent, data: { title: message('Updates · {title}', { title: message('Advisories') }) } },
    { path: 'backup', component: LoginComponent, title: 'Settings · Backup · Menshen' },
  ]), { provide: TitleStrategy, useClass: TranslatedTitleStrategy }] });
  const harness = await RouterTestingHarness.create();
  const cases = [...titles, ['events', 'Notifications · Events', '通知 · 事件'], ['advisories', 'Updates · Advisories', '更新 · 安全公告'], ['backup', 'Settings · Backup', '設定 · 備份']] as const;
  for (const [path, en, zh] of cases) {
    await harness.navigateByUrl('/' + path); await harness.fixture.whenStable();
    expect(document.title).toBe(zh + ' · Menshen');
    TestBed.inject(I18nService).setLanguage('en'); await harness.fixture.whenStable();
    expect(document.title).toBe(en + ' · Menshen');
    TestBed.inject(I18nService).setLanguage('zh-TW'); await harness.fixture.whenStable();
  }
});
it('renders Chinese shell navigation and a native language control beside the theme control', async () => {
  const fixture = await render(ShellComponent), root = fixture.nativeElement as HTMLElement;
  expect(root.querySelector('nav')?.textContent).toContain('代理主機'); expect(root.querySelector('nav')?.textContent).toContain('稽核紀錄');
  expect(root.querySelector('summary')?.textContent).toContain('管理員');
  const select = root.querySelector<HTMLSelectElement>('app-language-switch select')!;
  expect(select.closest('label')?.textContent).toContain('語言'); select.value = 'en'; select.dispatchEvent(new Event('change'));
  await fixture.whenStable(); expect(root.querySelector('nav')?.textContent).toContain('Proxy hosts'); expect(document.documentElement.lang).toBe('en');
});
it('renders Chinese Metrics filters, chart legends, table views and units', async () => {
  mockFetch(path => path.startsWith('/metrics') ? Response.json(metricsFixture()) : undefined);
  const fixture = await render(MetricsComponent), root = fixture.nativeElement as HTMLElement;
  expect(root.textContent).toContain('流量監控'); expect(root.textContent).toContain('已攔截'); expect(root.textContent).toContain('所有主機');
  expect(root.querySelector('.segmented')?.textContent).toContain('1 小時');
  const chart = root.querySelectorAll('app-chart')[2]!; chart.querySelector<HTMLButtonElement>('button')!.click(); fixture.detectChanges();
  expect(chart.querySelector('table')?.textContent).toContain('毫秒'); expect(chart.querySelector('table')?.textContent).toContain('時間');
  expect(root.textContent).toContain('example.test');
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable();
  expect(chart.querySelector('table')?.textContent).toContain('Time'); expect(root.textContent).toContain('Stopped');
});
it('renders the Chinese Backup warning and a known API error, with live English fallback', async () => {
  const fixture = await render(BackupComponent), root = fixture.nativeElement as HTMLElement;
  expect(root.textContent).toContain('私密金鑰、主金鑰'); expect(root.textContent).toContain('下載加密備份');
  fixture.componentInstance.state.error.set('Backup file is invalid or the passphrase is wrong'); fixture.detectChanges();
  expect(root.querySelector('[role=alert]')?.textContent).toBe('備份檔案無效或備份密語錯誤');
  TestBed.inject(I18nService).setLanguage('en'); await fixture.whenStable();
  expect(root.textContent).toContain('Download encrypted backup'); expect(root.querySelector('[role=alert]')?.textContent).toBe('Backup file is invalid or the passphrase is wrong');
});
it('shows the server language in the switch when it applies before the first render (options come from @for)', async () => {
  TestBed.configureTestingModule({ imports: [ShellComponent], providers: [provideRouter([])] });
  TestBed.inject(SessionStore).set({ ...sessionFixture, language: 'en' });
  const fixture = TestBed.createComponent(ShellComponent); await fixture.whenStable(); fixture.detectChanges();
  const select = (fixture.nativeElement as HTMLElement).querySelector<HTMLSelectElement>('app-language-switch select')!;
  expect(select.value).toBe('en'); expect(select.selectedOptions[0]?.value).toBe('en');
  TestBed.inject(I18nService).applyServerLanguage('zh-TW'); await fixture.whenStable();
  expect(select.value).toBe('zh-TW');
});
it.each([['login', LoginComponent, 'サインイン'], ['setup', SetupComponent, '管理者']] as const)('offers the language menu on the %s page before anyone has signed in', async (_name, component, expected) => {
  const fixture = await render<unknown>(component), root = fixture.nativeElement as HTMLElement;
  const select = root.querySelector<HTMLSelectElement>('app-language-switch select')!;
  expect(Array.from(select.options, option => option.textContent)).toEqual(['繁體中文', 'English', '日本語']);
  select.value = 'ja'; select.dispatchEvent(new Event('change')); await fixture.whenStable();
  expect(root.textContent).toContain(expected); expect(document.documentElement.lang).toBe('ja'); expect(localStorage.getItem('npc.language')).toBe('ja');
});
it('offers the same saved browser preference on the account page', async () => {
  mockFetch(path => path.startsWith('/api-tokens') ? Response.json(pageOf([])) : path === '/auth/passkeys' ? Response.json([]) : undefined);
  const fixture = await render(AccountComponent), root = fixture.nativeElement as HTMLElement;
  const select = root.querySelector<HTMLSelectElement>('app-language-switch select')!; expect(select.value).toBe('zh-TW');
  select.value = 'en'; select.dispatchEvent(new Event('change')); await fixture.whenStable();
  expect(root.textContent).toContain('Change password'); expect(localStorage.getItem('npc.language')).toBe('en');
});
