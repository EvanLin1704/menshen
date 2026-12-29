import type { Alert, Allowlist, Decision, WafCatalogue } from '@npc/shared';
import { WafCategoryKeySchema } from '@npc/shared';
import { mockFetch, pageOf } from '../hosts/testing';
export const alertPageOf = <T>(items: T[], truncated = false) => ({ ...pageOf(items), truncated });

export const stamp = '2026-10-30T00:00:00Z';
export const applyFixture = { generationId: 8, status: 'applied' as const };
export const statusFixture = { running: true, pid: 42, restarts: 0, lapi: true, bouncerRegistered: true, machineRegistered: true, lastHubUpdate: stamp,
  activeDecisions: 1, alertsLast24h: 2, hosts: { off: 1, detect: 0, block: 1 }, hubUpgradableCount: 1, trustedProxiesCount: 0,
  geoip: { enabled: false, source: 'dbip-lite' as const, edition: null, updatedAt: null, available: false },
  trustedProxies: { manual: [], cloudflare: false, cloudflareUpdatedAt: null, cloudflareCount: 0 } };
export const decisionFixture: Decision = { id: 1, value: '192.0.2.0/24', type: 'ban', origin: 'cscli', reason: 'Manual ban', createdAt: stamp, expiresAt: '2026-10-31T00:00:00Z' };
export const alertFixture: Alert = { id: 1, scenario: 'crowdsecurity/test', sourceIp: '192.0.2.1', sourceCountry: 'TW', hostId: null, hostName: null, matchedTarget: null, createdAt: stamp, eventsCount: 3, decisionsCount: 1, appsec: { matchedRules: ['942100', 'crowdsecurity/test-rule', '<script>bad</script>'], method: 'GET', uri: '/<script>attack</script>' } };
export const allowlistFixture: Allowlist = { name: 'npc-private', description: 'Private networks', createdAt: stamp, entries: [{ value: '10.0.0.0/8', expiresAt: null, note: 'LAN', createdAt: stamp }] };
export const hubFixture = { items: [{ type: 'appsec-rules', name: 'crowdsecurity/test-rule', status: 'upgradable', localVersion: '1.0', hubVersion: '1.1' }], snapshot: null, lastUpdateAt: stamp, lastUpgradeAt: null };
export const geoFixture = { enabled: false, source: 'dbip-lite', edition: '2026-10', updatedAt: stamp, available: true };
export const proxiesFixture = { manual: [], cloudflare: false, cloudflareUpdatedAt: stamp, cloudflareCount: 12 };
export const rulesFixture = [{ name: 'crowdsecurity/test-rule', description: 'A test rule', tags: ['test'] }];
export const catalogueFixture: WafCatalogue = {
  crsVersion: '4.0.0-rc1', paranoiaLevel: 2, hitsTruncated: false, generatedAt: stamp,
  categories: WafCategoryKeySchema.options.map(key => ({ key, rules: key === 'sqli' ? { pl1: 19, pl2: 32, pl3: 7, pl4: 2 } : key === 'xss' ? { pl1: 25, pl2: 8, pl3: 0, pl4: 0 } : { pl1: 0, pl2: 0, pl3: 0, pl4: 0 }, hits24h: key === 'xss' ? 4 : 0 })),
  virtualPatches: [
    { name: 'crowdsecurity/vpatch-CVE-2021-44228', cves: ['CVE-2021-44228'], description: 'Log4Shell <script>x</script>', hits24h: 2 },
    { name: 'crowdsecurity/vpatch-connectwise-auth-bypass', cves: [], description: 'Detect exploitation of auth bypass in ConnectWise ScreenConnect', hits24h: 0 },
    ...Array.from({ length: 28 }, (_, i) => ({ name: `crowdsecurity/vpatch-CVE-2020-${1000 + i}`, cves: [`CVE-2020-${1000 + i}`], description: `Test patch ${i}`, hits24h: 0 })),
  ],
  genericRules: [{ name: 'crowdsecurity/generic-wordpress-uploads-php', description: 'Detect php execution in wordpress uploads directory', hits24h: 1 }],
};
export const fetchUrl = (input: RequestInfo | URL): string => typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
export function securityFetch(extra: (path: string, init?: RequestInit) => Response | undefined = () => undefined) {
  return mockFetch((path, init) => {
    const custom = extra(path, init); if (custom) return custom;
    if (init?.method !== 'GET') return undefined;
    const pathname = path.split('?')[0];
    if (pathname === '/security/status') return Response.json(statusFixture);
    if (pathname === '/security/decisions') return Response.json(pageOf([decisionFixture]));
    if (pathname === '/security/alerts') return Response.json(alertPageOf([alertFixture]));
    if (pathname === '/security/allowlists') return Response.json([allowlistFixture]);
    if (pathname === '/security/hub') return Response.json(hubFixture);
    if (pathname === '/security/geoip') return Response.json(geoFixture);
    if (pathname === '/security/trusted-proxies') return Response.json(proxiesFixture);
    if (pathname === '/security/appsec-rules') return Response.json(rulesFixture);
    if (pathname === '/security/waf/catalogue') return Response.json(catalogueFixture);
    if (pathname?.endsWith('/waf-exclusions')) return Response.json([]);
    return undefined;
  });
}
