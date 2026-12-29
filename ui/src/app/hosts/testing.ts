import { TestBed } from '@angular/core/testing';
import type { Type } from '@angular/core';
import { ActivatedRoute, convertToParamMap, provideRouter } from '@angular/router';
import { vi } from 'vitest';
import type { AccessList, Certificate, DeadHost, DnsCredential, HealthStatuses, NotificationsStatus, ProxyHost, RedirectionHost, Settings, Stream } from '@npc/shared';
import { SessionStore } from '../core/api/session.store';
import { ConfirmTestHost } from '../ui/confirm/confirm.testing';
import { sessionFixture, httpSecurityFixture, proxySecurityFixture, securitySettingsFixture, updatesSettingsFixture, notificationsSettingsFixture } from '../core/api/test-fixtures';

const resource = { id: 1, ownerUserId: 1, createdAt: '2026-10-29T00:00:00Z', updatedAt: '2026-10-29T00:00:00Z' };
const tls = { certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false };
export const proxyFixture: ProxyHost = { ...resource, ...tls, ...proxySecurityFixture, domainNames: ['proxy.example.test'], forwardScheme: 'http', forwardHost: 'upstream', forwardPort: 80, allowWebsocketUpgrade: true, blockExploits: false, cachingEnabled: false, accessListId: null, advancedConfig: '', enabled: true, locations: [], healthCheck: false, healthCheckPath: '/' };
export const redirectFixture: RedirectionHost = { ...resource, ...tls, ...httpSecurityFixture, domainNames: ['redirect.example.test'], forwardScheme: 'auto', forwardDomainName: 'destination.example.test', forwardHttpCode: 301, preservePath: true, blockExploits: false, advancedConfig: '', enabled: true };
export const deadFixture: DeadHost = { ...resource, ...tls, ...httpSecurityFixture, domainNames: ['404.example.test'], advancedConfig: '', enabled: true };
export const streamFixture: Stream = { ...resource, incomingPort: 3306, forwardingHost: 'database', forwardingPort: 3306, tcpForwarding: true, udpForwarding: false, enabled: true, allowedSources: [], crowdsecBans: true, geoMode: 'off', geoCountries: [], healthCheck: false };
export const accessFixture: AccessList = { ...resource, name: 'Office access', satisfyAny: false, passAuth: false, auth: [{ username: 'alice' }], clients: [{ address: '192.0.2.0/24', directive: 'allow' }] };
export const certificateFixture: Certificate = { ...resource, name: 'Example certificate', provider: 'acme', kind: 'server', challenge: 'dns-01', dnsCredentialId: 1, domainNames: ['example.test', '*.example.test'], keyType: 'ec256', status: 'issued', notBefore: '2026-10-29T00:00:00Z', notAfter: '2027-01-29T00:00:00Z', issuer: 'Test CA', serial: '13', fingerprintSha256: 'a'.repeat(64), lastError: null, lastAttemptAt: '2026-10-29T00:00:00Z', nextRenewalCheckAt: '2026-10-30T00:00:00Z', renewedAt: null };
export const dnsFixture: DnsCredential = { ...resource, name: 'Cloudflare zone', provider: 'cloudflare' };
export const settingsFixture: Settings = { mcp: { enabled: false }, logs: { enabled: true, retentionDays: 7, maxTotalMiB: 1024 }, general: { language: 'zh-TW' }, security: structuredClone(securitySettingsFixture), updates: structuredClone(updatesSettingsFixture), notifications: structuredClone(notificationsSettingsFixture), nginx: { defaultSite: { mode: 'close_444' }, publicHttpsPort: 443 }, acme: { email: 'acme@example.test', directoryUrl: 'https://acme-v02.api.letsencrypt.org/directory', caBundlePath: null, profile: null, keyType: 'ec256', tosAcceptedAt: '2026-10-29T00:00:00Z' } };
export const pemFixture = '-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n';
export const keyFixture = '-----BEGIN PRIVATE KEY-----\nTEST\n-----END PRIVATE KEY-----\n';
const healthStatusesFixture: HealthStatuses = { items: [] };
export const channelsFixture = (channelsEnabled: number): NotificationsStatus => ({ channelsEnabled, channelsTotal: channelsEnabled, queued: 0, failed: 0, lastSentAt: null, lastError: null, nextDigestAt: null });
export const pageOf = (items: unknown[], page = 1, total = items.length) => ({ items, page, perPage: 200, total });

export function mockFetch(extra: (path: string, init?: RequestInit) => Response | undefined = () => undefined) {
  const collections = new Map<string, unknown[]>([['/proxy-hosts', [proxyFixture]], ['/redirection-hosts', [redirectFixture]], ['/dead-hosts', [deadFixture]], ['/streams', [streamFixture]], ['/access-lists', [accessFixture]], ['/certificates', [certificateFixture]], ['/dns-credentials', [dnsFixture]]]);
  const mock = vi.fn<typeof fetch>().mockImplementation((input, init) => {
    const url = new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url, 'http://npc.test'), path = url.pathname.replace('/api/v1', '');
    const custom = extra(path + url.search, init) ?? extra(path, init);
    if (custom) return Promise.resolve(custom);
    if (init?.method && init.method !== 'GET') return Promise.reject(new Error(`Unexpected mutation ${path}`));
    if (path.endsWith('/waf-exclusions') || path === '/security/appsec-rules') return Promise.resolve(Response.json([]));
    if (path === '/settings') return Promise.resolve(Response.json(settingsFixture));
    if (path === '/health-checks') return Promise.resolve(Response.json(healthStatusesFixture));
    if (path === '/notifications/status') return Promise.resolve(Response.json(channelsFixture(1)));
    const collection = collections.get(path);
    if (collection) return Promise.resolve(Response.json(pageOf(collection)));
    const item = collections.get(path.slice(0, path.lastIndexOf('/')))?.[0];
    if (item) return Promise.resolve(Response.json(item));
    return Promise.reject(new Error(`Unexpected endpoint ${path}`));
  });
  vi.stubGlobal('fetch', mock); return mock;
}
export async function render<T>(component: Type<T>, kind = 'proxy', id?: string, role: 'admin' | 'operator' | 'viewer' = 'admin') {
  await TestBed.configureTestingModule({ imports: [component, ConfirmTestHost], providers: [provideRouter([]), { provide: ActivatedRoute, useValue: { snapshot: { data: { kind }, paramMap: convertToParamMap(id ? { id } : {}) } } }] }).compileComponents();
  TestBed.inject(SessionStore).set({ ...sessionFixture, user: { ...sessionFixture.user, role } });
  const fixture = TestBed.createComponent(component); await fixture.whenStable(); fixture.detectChanges(); await fixture.whenStable(); fixture.detectChanges(); return fixture;
}
