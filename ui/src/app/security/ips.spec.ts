import { TestBed } from '@angular/core/testing';
import { provideRouter } from '@angular/router';
import type { IpsStatus } from '@npc/shared';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { securityFetch } from './testing';
import { SecurityIpsComponent } from './ips';

beforeEach(() => localStorage.setItem('npc.language', 'en'));
afterEach(() => { localStorage.removeItem('npc.language'); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

const running: IpsStatus = { installed: true, enabled: true, container: true, running: true, version: '8.0.8 RELEASE', uptimeSeconds: 93_780,
  rules: { loaded: 51_628, failed: 0, updatedAt: '2026-11-11T04:05:00Z' }, capture: { packets: 120_000, drops: 3 }, alertsLast24h: 7 };
const idle: IpsStatus = { ...running, enabled: false, running: false, version: null, uptimeSeconds: null, rules: { loaded: null, failed: null, updatedAt: null }, capture: { packets: null, drops: null }, alertsLast24h: 0 };
const button = (root: HTMLElement, text: string) => [...root.querySelectorAll('button')].find(item => item.textContent?.includes(text));
async function render(status: IpsStatus, role: 'admin' | 'viewer' = 'admin', update?: unknown) {
  let current = status;
  const mock = securityFetch((path, init) => {
    if (path === '/security/ips' && init?.method === 'PATCH') current = { ...current, ...JSON.parse(init.body as string) as { enabled: boolean } };
    return path === '/security/ips' ? Response.json(current) :
    path === '/security/ips/rules/update' && init?.method === 'POST' ? Response.json(update) : undefined;
  });
  await TestBed.configureTestingModule({ imports: [SecurityIpsComponent], providers: [provideRouter([])] }).compileComponents();
  TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
  const fixture = TestBed.createComponent(SecurityIpsComponent); await fixture.whenStable(); fixture.detectChanges();
  return { fixture, mock, root: fixture.nativeElement as HTMLElement, set: (value: IpsStatus) => { current = value; } };
}

describe('Security → IPS', () => {
  it('shows a running IPS with rules, packets, alerts and uptime', async () => {
    const { root } = await render(running);
    expect(root.querySelector('.status')?.textContent).toBe('Running');
    expect([...root.querySelectorAll('.stat .value')].map(item => item.textContent?.trim())).toEqual(['51,628', expect.stringContaining('2026') as unknown as string, '120,000', '7']);
    expect(root.textContent).toContain('Dropped: 3'); expect(root.textContent).toContain('Suricata 8.0.8 RELEASE, up for 1 d 2 h');
    expect(root.querySelector('a[href="/alerts"]')).not.toBeNull();
  });
  it('shows the default off state without counters and keeps the switch from viewers', async () => {
    const { root } = await render(idle, 'viewer');
    expect(root.querySelector('.status')?.textContent).toBe('Off');
    expect(root.textContent).toContain('The IPS is off.'); expect(root.textContent).toContain('500 MB');
    expect(root.querySelector('.stats')).toBeNull();
    expect(button(root, 'the IPS')).toBeUndefined(); expect(button(root, 'Update rules now')).toBeUndefined();
  });
  it('turns the IPS on, downloads the rules at once and follows the start until it runs', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'] });
    try {
      const { fixture, mock, root, set } = await render(idle, 'admin', { outcome: 'applied', running: false, count: 51_628, updatedAt: '2026-11-11T05:00:00Z' });
      expect(button(root, 'Update rules now')).toBeUndefined();
      await fixture.componentInstance.turn(true); fixture.detectChanges();
      expect(mock.mock.calls.flatMap(([, init]) => init?.method === 'PATCH' ? [init.body] : [])).toEqual(['{"enabled":true}']);
      expect(mock.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(true);
      expect(root.querySelector('.status')?.textContent).toBe('Starting…'); expect(root.textContent).toContain('The IPS is starting and loading its rules.');
      set(running); await vi.advanceTimersByTimeAsync(3000); fixture.detectChanges();
      expect(root.querySelector('.status')?.textContent).toBe('Running');
      const calls = mock.mock.calls.length; await vi.advanceTimersByTimeAsync(9000); expect(mock.mock.calls).toHaveLength(calls);
    } finally { vi.useRealTimers(); }
  });
  it('turns the IPS off without touching the rules', async () => {
    const { fixture, mock, root } = await render(running);
    expect(button(root, 'Turn off the IPS')).toBeDefined();
    await fixture.componentInstance.turn(false); fixture.detectChanges();
    expect(root.querySelector('.status')?.textContent).toBe('Stopping…');
    expect(mock.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(false);
    fixture.destroy();
  });
  it('explains how to start a missing ips container and cannot turn the IPS on without it', async () => {
    const { root } = await render({ ...idle, container: false });
    expect(root.querySelector('.status')?.textContent).toBe('Not running');
    expect(root.textContent).toContain('docker compose up -d');
    expect(button(root, 'Turn on the IPS')?.disabled).toBe(true);
  });
  it('lets an admin update the rules and reports a prepared set while the IPS is off', async () => {
    const { fixture, mock, root } = await render({ ...running, running: false }, 'admin', { outcome: 'applied', running: false, count: 51_628, updatedAt: '2026-11-11T05:00:00Z' });
    await fixture.componentInstance.updateRules(); fixture.detectChanges();
    expect(mock.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(true);
    expect(root.querySelector('.result')?.textContent).toBe('IPS rules prepared (51,628); they load when the IPS starts.');
  });
  it('reports a rollback as an error', async () => {
    const { fixture, root } = await render(running, 'admin', { outcome: 'rolled_back', running: true, count: 51_628, updatedAt: '2026-11-11T05:00:00Z' });
    await fixture.componentInstance.updateRules(); fixture.detectChanges();
    expect(root.querySelector('.result')?.textContent).toBe('The new IPS rules failed to load; the previous rules were restored.');
  });
});
