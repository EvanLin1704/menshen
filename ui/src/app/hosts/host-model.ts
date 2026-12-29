import { translate } from '../core/i18n/i18n';
import type { Language, TranslationKey } from '../core/i18n/i18n';
import { DeadHostInputSchema, DeadHostSchema, ProxyHostInputSchema, ProxyHostSchema, RedirectionHostInputSchema, RedirectionHostSchema, StreamInputSchema, StreamSchema } from '@npc/shared';
import type { DeadHost, ProxyHost, RedirectionHost, Stream, z } from '@npc/shared';

export type HostKind = 'proxy' | 'redirection' | '404' | 'streams';
export type Host = ProxyHost | RedirectionHost | DeadHost | Stream;
export function hostDefinition(kind: HostKind): { path: string; title: TranslationKey; schema: z.ZodType<Host>; input: z.ZodType } {
  switch (kind) {
    case 'proxy': return { path: '/proxy-hosts', title: 'Proxy hosts', schema: ProxyHostSchema, input: ProxyHostInputSchema };
    case 'redirection': return { path: '/redirection-hosts', title: 'Redirection hosts', schema: RedirectionHostSchema, input: RedirectionHostInputSchema };
    case '404': return { path: '/dead-hosts', title: '404 hosts', schema: DeadHostSchema, input: DeadHostInputSchema };
    case 'streams': return { path: '/streams', title: 'Streams', schema: StreamSchema, input: StreamInputSchema };
  }
}
export function hostLabel(host: Host, language: Language = 'en'): string { return 'domainNames' in host ? host.domainNames.join(', ') : translate('Port {port}', language, { port: host.incomingPort }); }
export function destination(host: Host, language: Language = 'en'): string {
  if ('forwardingHost' in host) return `${host.forwardingHost}:${host.forwardingPort} (${[host.tcpForwarding ? 'TCP' : '', host.udpForwarding ? 'UDP' : ''].filter(Boolean).join(' / ')})`;
  if ('forwardHost' in host) return `${host.forwardScheme}://${host.forwardHost.includes(':') ? '[' + host.forwardHost + ']' : host.forwardHost}:${host.forwardPort}`;
  if ('forwardDomainName' in host) return `${host.forwardScheme}://${host.forwardDomainName} (${host.forwardHttpCode})`;
  return translate('404 Not found', language);
}
