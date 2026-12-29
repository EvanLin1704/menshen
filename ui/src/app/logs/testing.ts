import type { AccessLogPage, HttpAccessEntry, StreamAccessEntry } from '@npc/shared';

export const httpEntry: HttpAccessEntry = {
  time: '2026-11-20T04:15:10.000Z', clientIp: '198.51.100.7', country: 'TW', hostId: 1, hostKind: 'proxy', host: 'proxy.example.test',
  method: 'GET', uri: '/normal?page=1', protocol: 'HTTP/1.1', status: 200, bytesSent: 1534, requestTimeMs: 4, upstreamStatus: '200',
  userAgent: 'curl/8.17.0', referer: 'https://ref.example.test/', tls: 'TLSv1.3', stopped: false,
};
export const blockedEntry: HttpAccessEntry = {
  ...httpEntry, time: '2026-11-20T04:15:11.000Z', clientIp: '198.51.100.8', country: null, uri: '/?x=%3Cscript%3E', status: 403,
  bytesSent: 230, requestTimeMs: 6, upstreamStatus: null, tls: null, referer: '', stopped: true,
};
export const redirectEntry: HttpAccessEntry = { ...httpEntry, hostKind: 'redirection', host: 'redirect.example.test', status: 301, uri: '/old' };
export const streamEntry: StreamAccessEntry = {
  time: '2026-11-20T04:26:26.000Z', clientIp: '198.51.100.7', country: 'JP', streamId: 1, listenPort: 3306, protocol: 'tcp', status: 200,
  bytesReceived: 84, bytesSent: 132, sessionTimeMs: 1520, upstream: '192.0.2.4:3306',
};
const meta = { nextCursor: null, truncated: false, scannedBytes: 4096, oldestAt: '2026-11-19T00:00:00.000Z', enabled: true, retentionDays: 7, totalBytes: 1048576 };
export function httpPage(items: HttpAccessEntry[], extra: Partial<AccessLogPage> = {}): AccessLogPage { return { kind: 'http', items, ...meta, ...extra } as AccessLogPage; }
export function streamPage(items: StreamAccessEntry[], extra: Partial<AccessLogPage> = {}): AccessLogPage { return { kind: 'stream', items, ...meta, ...extra } as AccessLogPage; }
