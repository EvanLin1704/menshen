import { TestBed } from '@angular/core/testing';
import type { Type } from '@angular/core';
import { ActivatedRoute, provideRouter } from '@angular/router';
import { AdvisoryQuerySchema, AdvisoryUpdateSchema, ChannelInputSchema, ChannelPatchSchema, CheckRequestSchema, EventQuerySchema, OutboxQuerySchema, ReleaseQuerySchema, SettingsPatchSchema, defaultRouting } from '@npc/shared';
import type { Advisory, Channel, ChannelTestResult, CheckResult, Event, IntelSources, Inventory, NotificationsStatus, OutboxRow, Release } from '@npc/shared';
import { SessionStore } from '../core/api/session.store';
import { sessionFixture } from '../core/api/test-fixtures';
import { mockFetch, settingsFixture } from '../hosts/testing';
import { ConfirmTestHost } from '../ui/confirm/confirm.testing';

export const stamp = '2026-10-30T00:00:00.000Z';
export const inventoryFixture: Inventory = { generatedAt: stamp, items: [
  { component: 'nginx', label: 'nginx', kind: 'image', version: '1.30.6', latestVersion: '1.30.7', newer: true, releaseUrl: 'https://nginx.org/en/download.html', advisories: { critical: 1, high: 2, medium: 3, low: 0 }, sources: ['github_releases', 'nginx_advisories'], sourceStatus: 'ok' },
  { component: 'geoip', label: 'geoip', kind: 'data', version: '2026-10', latestVersion: null, newer: false, releaseUrl: null, advisories: { critical: 0, high: 0, medium: 0, low: 0 }, sources: ['dbip'], sourceStatus: 'stale' },
] };
export const releaseFixture: Release = { id: 1, component: 'nginx', version: '1.30.7', publishedAt: stamp, url: 'https://nginx.org/en/download.html', isNewer: true, seenAt: stamp, notifiedAt: null };
export const advisoryFixture: Advisory = { id: 'CVE-2026-12345', component: 'nginx', source: 'nginx_advisories', severity: 'high', cvss: 8.1, summary: 'Synthetic advisory <script>escaped</script>', url: 'https://nginx.org/en/security_advisories.html', affected: '< 1.30.7', fixedVersion: '1.30.7', publishedAt: stamp, seenAt: stamp, status: 'open', ignoredUntil: null, note: '' };
export const sourcesFixture: IntelSources = { running: false, items: [{ name: 'nginx-releases', kind: 'github_releases', url: 'https://api.github.com/repos/nginx/nginx/releases', etag: null, lastModified: null, lastCheckedAt: stamp, nextCheckAt: '2026-10-30T06:00:00.000Z', lastStatus: 'ok', lastError: null, consecutiveFailures: 0 }] };
export const checkFixture: CheckResult = { startedAt: stamp, finishedAt: '2026-10-30T00:00:02.000Z', results: [{ name: 'nginx-releases', status: 'failed', releases: 1, advisories: 0, error: 'Source unavailable <script>escaped</script>' }] };
export const telegramFixture: Channel = { id: 1, kind: 'telegram', name: 'Operations', enabled: true, config: { chatId: '-1001234567890', threadId: null }, threshold: 'high', digestHour: 8, quietFrom: 1320, quietTo: 420, routing: { ...defaultRouting }, hasSecret: true, lastTestAt: null, lastTestOk: null, createdAt: stamp, updatedAt: stamp };
export const emailFixture: Channel = { ...telegramFixture, id: 2, kind: 'email', name: 'Security mail', config: { host: 'smtp.example.com', port: 587, security: 'starttls', username: 'npc@example.com', from: 'npc@example.com', recipients: { critical: ['oncall@example.com'], high: ['security@example.com'], medium: [], low: [] } }, quietFrom: null, quietTo: null, lastTestAt: stamp, lastTestOk: true };
export const testFixture: ChannelTestResult = { ok: false, error: 'Relay refused the test <script>escaped</script>', durationMs: 125, testedAt: stamp };
export const eventFixture: Event = { id: 3, type: 'advisory', severity: 'high', key: 'advisory:nginx:2026-10-30', title: 'Example advisory affects nginx', body: 'A synthetic finding <img src=x onerror=alert(1)>', data: { component: 'nginx', detail: '<script>escaped</script>' }, occurrences: 4, delivery: 'immediate', createdAt: stamp, lastSeenAt: stamp };
export const outboxFixture: OutboxRow = { id: 4, channelId: 1, eventId: 3, digestId: null, status: 'failed', attempts: 20, nextAttemptAt: null, lastError: 'Synthetic delivery failure', sentAt: null, createdAt: stamp };
export const notificationStatusFixture: NotificationsStatus = { channelsEnabled: 2, channelsTotal: 2, queued: 3, failed: 1, lastSentAt: stamp, lastError: null, nextDigestAt: '2026-10-31T00:00:00.000Z' };
export const applyFixture = { generationId: null, status: 'unchanged' as const };
export const jsonBody = (init?: RequestInit): unknown => init?.body === undefined ? undefined : JSON.parse(init.body as string) as unknown;
export const fetchPath = (input: RequestInfo | URL): string => typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;

export function p3Fetch(extra: (path: string, init?: RequestInit) => Response | undefined = () => undefined) {
  return mockFetch((path, init) => {
    const url = new URL(path, 'http://npc.test'), name = url.pathname, method = init?.method ?? 'GET', query = Object.fromEntries(url.searchParams);
    if (method === 'GET') {
      if (name === '/updates/releases') ReleaseQuerySchema.parse(query);
      else if (name === '/updates/advisories') AdvisoryQuerySchema.parse(query);
      else if (name === '/notifications/events') EventQuerySchema.parse(query);
      else if (name === '/notifications/outbox') OutboxQuerySchema.parse(query);
      else if (name.startsWith('/updates/') || name.startsWith('/notifications/') || name === '/settings') {
        if (url.search) throw new Error(`Unexpected query ${path}`);
      }
    } else {
      const body = jsonBody(init);
      if (method === 'PATCH' && name === '/settings') SettingsPatchSchema.parse(body);
      else if (method === 'PATCH' && name.startsWith('/updates/advisories/')) AdvisoryUpdateSchema.parse(body);
      else if (method === 'POST' && name === '/updates/check') CheckRequestSchema.parse(body);
      else if (method === 'POST' && name === '/notifications/channels') ChannelInputSchema.parse(body);
      else if (method === 'PATCH' && /^\/notifications\/channels\/\d+$/.test(name)) ChannelPatchSchema.parse(body);
      else if ((method === 'DELETE' && /^\/notifications\/channels\/\d+$/.test(name)) || (method === 'POST' && /^\/notifications\/(channels\/\d+\/test|outbox\/\d+\/retry)$/.test(name))) {
        if (body !== undefined) throw new Error(`Unexpected request body ${path}`);
      } else if (name.startsWith('/updates/') || name.startsWith('/notifications/')) throw new Error(`Unexpected mutation ${method} ${path}`);
    }
    const response = extra(path, init); if (response) return response;
    if (method !== 'GET') return undefined;
    const page = (items: unknown[]) => ({ items, page: Number(query['page'] ?? 1), perPage: Number(query['perPage'] ?? 50), total: items.length });
    switch (name) {
      case '/settings': return Response.json(settingsFixture);
      case '/updates/inventory': return Response.json(inventoryFixture);
      case '/updates/releases': return Response.json(page([releaseFixture]));
      case '/updates/advisories': return Response.json(page([advisoryFixture]));
      case '/updates/sources': return Response.json(sourcesFixture);
      case '/notifications/channels': return Response.json({ items: [telegramFixture, emailFixture] });
      case '/notifications/events': return Response.json(page([eventFixture]));
      case '/notifications/outbox': return Response.json(page([outboxFixture]));
      case '/notifications/status': return Response.json(notificationStatusFixture);
    }
    if (name.startsWith('/updates/') || name.startsWith('/notifications/')) throw new Error(`Unexpected P3 endpoint ${path}`);
    return undefined;
  });
}

export async function renderP3<T>(component: Type<T>, page = 'inventory', role: 'admin' | 'operator' | 'viewer' = 'admin') {
  await TestBed.configureTestingModule({ imports: [component, ConfirmTestHost], providers: [provideRouter([]), { provide: ActivatedRoute, useValue: { snapshot: { data: { page, list: page } } } }] }).compileComponents();
  TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
  const fixture = TestBed.createComponent(component); await fixture.whenStable(); fixture.detectChanges(); await fixture.whenStable(); fixture.detectChanges(); return fixture;
}
