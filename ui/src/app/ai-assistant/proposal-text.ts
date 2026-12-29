/* eslint-disable security/detect-object-injection -- Keys are closed unions checked by the shared proposal schema. */
import type { Certificate, GeoMode, HeaderPreset, Proposal, ProposalChange, ProposalFailure, ProposalFieldName, ProposalRisk, ProposalStatus, ProposalValue, RateLimitPreset, RedirectionHost, SecuritySettings, WafMode, WafRemediation } from '@npc/shared';
import type { I18nService, TranslationKey } from '../core/i18n/i18n';
import type { HostKind } from '../hosts/host-model';
import { thresholdPresets, wafCategories } from '../security/waf-categories';
import type { IconName } from '../ui/icon/icon-names';

export type Tone = 'neutral' | 'success' | 'warning' | 'danger' | 'info';

export const statusTexts: Readonly<Record<ProposalStatus, { readonly label: TranslationKey; readonly tone: Tone }>> = {
  pending: { label: 'Awaiting approval', tone: 'warning' },
  applying: { label: 'Applying', tone: 'info' },
  applied: { label: 'Applied', tone: 'success' },
  failed: { label: 'Failed', tone: 'danger' },
  rejected: { label: 'Rejected', tone: 'neutral' },
  cancelled: { label: 'Withdrawn', tone: 'neutral' },
  expired: { label: 'Expired', tone: 'neutral' },
  outdated: { label: 'Outdated', tone: 'neutral' },
};
export function isOpen(status: ProposalStatus): boolean { return status === 'pending' || status === 'applying'; }

export const riskTexts: Readonly<Record<ProposalRisk, { readonly label: TranslationKey; readonly tone: 'warning' | 'danger'; readonly rank: number }>> = {
  deletes: { label: 'Deletes settings', tone: 'danger', rank: 0 },
  waf_off: { label: 'WAF stops blocking', tone: 'danger', rank: 1 },
  access_opened: { label: 'Access rules loosened or changed', tone: 'warning', rank: 2 },
  encryption_weaker: { label: 'Weaker HTTPS protection', tone: 'warning', rank: 3 },
  service_exposed: { label: 'Opens a service or domain to visitors', tone: 'warning', rank: 4 },
  destination_changed: { label: 'Traffic goes to a different destination', tone: 'warning', rank: 5 },
  waf_weaker: { label: 'Weaker WAF protection', tone: 'warning', rank: 6 },
  fail_open: { label: 'Requests pass when the WAF does not answer', tone: 'warning', rank: 7 },
  service_stopped: { label: 'Stops a service or removes a domain', tone: 'warning', rank: 8 },
  ban_lifted: { label: 'Lifts an IP ban', tone: 'warning', rank: 9 },
  logs_reduced: { label: 'Keeps fewer connection records', tone: 'warning', rank: 10 },
  updates_off: { label: 'Turns off automatic updates', tone: 'warning', rank: 11 },
};
export const riskText = (risk: ProposalRisk): (typeof riskTexts)[ProposalRisk] => riskTexts[risk];
export function sortedRisks(risks: readonly ProposalRisk[]): readonly ProposalRisk[] {
  return [...new Set(risks)].sort((a, b) => riskTexts[a].rank - riskTexts[b].rank);
}
export function riskList(risks: readonly ProposalRisk[], i18n: I18nService): string {
  return i18n.list(sortedRisks(risks).map(risk => i18n.t(riskTexts[risk].label)));
}

const savedOnly: TranslationKey = 'The settings are saved but may not be in effect. Check the nginx status on the dashboard.';
export const failureTexts: Readonly<Record<ProposalFailure['code'], { readonly title: TranslationKey; readonly saved: TranslationKey }>> = {
  certificate_failed: { title: 'The certificate was not issued.', saved: savedOnly },
  operation_rejected: { title: 'One of the changes was rejected.', saved: savedOnly },
  nginx_rejected: { title: 'nginx rejected the new configuration.', saved: 'The settings are saved but not in effect. nginx keeps running with the previous configuration.' },
  apply_failed: { title: 'The new configuration could not be applied.', saved: savedOnly },
  unban_failed: { title: 'The IP ban could not be lifted.', saved: 'The changes to hosts and settings are in effect. IP bans listed after this one were not lifted.' },
  not_authorized: { title: 'The approver’s account is disabled or is no longer an administrator.', saved: savedOnly },
  interrupted: { title: 'Menshen restarted while the changes were being applied.', saved: 'The settings are saved. Check that your hosts work as expected.' },
};
export function failureConsequence(failure: ProposalFailure): TranslationKey { return failure.saved ? failureTexts[failure.code].saved : 'No host or setting was changed.'; }

type Outcome = Exclude<ProposalStatus, 'pending' | 'applying' | 'failed'>;
export const outcomeTexts: Readonly<Record<Outcome, { readonly title: TranslationKey; readonly detail: TranslationKey | null; readonly icon: IconName; readonly look: 'success' | 'plain' }>> = {
  applied: { title: 'All changes are in effect.', detail: null, icon: 'circle-check', look: 'success' },
  rejected: { title: 'This proposal was rejected.', detail: 'Nothing was applied.', icon: 'circle-x', look: 'plain' },
  cancelled: { title: 'The AI withdrew this proposal.', detail: 'Nothing was applied.', icon: 'circle-off', look: 'plain' },
  expired: { title: 'This proposal was not approved in time.', detail: 'Nothing was applied. If you still need the changes, ask the AI to propose them again.', icon: 'clock', look: 'plain' },
  outdated: { title: 'The settings have changed since this was proposed.', detail: 'This proposal changed no host or setting. Ask the AI to propose the changes again.', icon: 'history', look: 'plain' },
};

export function outcomeText(status: ProposalStatus | undefined): (typeof outcomeTexts)[Outcome] | null {
  return status === undefined || status === 'pending' || status === 'applying' || status === 'failed' ? null : outcomeTexts[status];
}

type SubjectKind = ProposalChange['subject']['kind'];
type HostSubject = Exclude<SubjectKind, 'certificate' | 'address' | 'settings'>;
const hostActions: Readonly<Record<'add' | 'change' | 'enable' | 'disable' | 'delete', Readonly<Record<HostSubject, TranslationKey>>>> = {
  add: { proxy: 'Add proxy host', redirection: 'Add redirection host', dead: 'Add 404 host', stream: 'Add stream' },
  change: { proxy: 'Change proxy host', redirection: 'Change redirection host', dead: 'Change 404 host', stream: 'Change stream' },
  enable: { proxy: 'Enable proxy host', redirection: 'Enable redirection host', dead: 'Enable 404 host', stream: 'Enable stream' },
  disable: { proxy: 'Disable proxy host', redirection: 'Disable redirection host', dead: 'Disable 404 host', stream: 'Disable stream' },
  delete: { proxy: 'Delete proxy host', redirection: 'Delete redirection host', dead: 'Delete 404 host', stream: 'Delete stream' },
};
const hostPaths: Readonly<Record<SubjectKind, HostKind | null>> = {
  proxy: 'proxy', redirection: 'redirection', dead: '404', stream: 'streams', certificate: null, address: null, settings: null,
};
export function keepsCertificates(proposal: Proposal): boolean {
  return (proposal.status === 'outdated' || (proposal.status === 'failed' && proposal.failure?.saved === false)) && proposal.changes.some(change => change.type === 'request_certificate');
}
export function hostLink(change: ProposalChange, proposal: Pick<Proposal, 'status' | 'failure'>): readonly (string | number)[] | null {
  const path = hostPaths[change.subject.kind];
  if (path === null || change.subject.id === null || (change.type === 'delete_host' && (proposal.status === 'applied' || proposal.failure?.saved))) return null;
  return ['/hosts', path, change.subject.id, 'edit'];
}
function hostSubject(kind: SubjectKind): HostSubject | null { return kind === 'certificate' || kind === 'address' || kind === 'settings' ? null : kind; }
export function changeAction(change: ProposalChange): TranslationKey {
  const host = hostSubject(change.subject.kind);
  switch (change.type) {
    case 'create_proxy_host': return hostActions.add.proxy;
    case 'create_redirection_host': return hostActions.add.redirection;
    case 'create_dead_host': return hostActions.add.dead;
    case 'create_stream': return hostActions.add.stream;
    case 'update_proxy_host': return hostActions.change.proxy;
    case 'update_redirection_host': return hostActions.change.redirection;
    case 'update_dead_host': return hostActions.change.dead;
    case 'update_stream': return hostActions.change.stream;
    case 'set_host_enabled': {
      const enabled = change.fields.find(field => field.name === 'enabled')?.after;
      return host === null || typeof enabled !== 'boolean' ? 'Enable or disable host' : hostActions[enabled ? 'enable' : 'disable'][host];
    }
    case 'delete_host': return host === null ? 'Delete host' : hostActions.delete[host];
    case 'add_waf_exclusion': return 'Add WAF exclusion';
    case 'remove_waf_exclusion': return 'Delete WAF exclusion';
    case 'update_settings': return 'Change global settings';
    case 'unban': return 'Unban address';
    case 'request_certificate': return 'Request certificate';
  }
}
export function changeSubject(change: ProposalChange): string { return change.subject.kind === 'settings' ? '' : change.subject.name; }

type Layout = 'created' | 'removed' | 'changed';
export function changeLayout(type: ProposalChange['type']): Layout {
  switch (type) {
    case 'create_proxy_host': case 'create_redirection_host': case 'create_dead_host': case 'create_stream': case 'add_waf_exclusion': case 'request_certificate': return 'created';
    case 'delete_host': case 'remove_waf_exclusion': case 'unban': return 'removed';
    case 'update_proxy_host': case 'update_redirection_host': case 'update_dead_host': case 'update_stream': case 'set_host_enabled': case 'update_settings': return 'changed';
  }
}

export type ShownValue = string | readonly string[];
type Format = (value: ProposalValue, i18n: I18nService) => ShownValue;
type Choices<Value extends string> = Readonly<Record<Value, TranslationKey>>;

const plain: Format = (value, i18n) => {
  if (value === null) return i18n.t('None');
  if (typeof value === 'boolean') return i18n.t(value ? 'On' : 'Off');
  if (typeof value === 'number') return String(value);
  if (typeof value === 'string') return value;
  if (Array.isArray(value)) return value.length ? value : i18n.t('None');
  return 'operation' in value ? i18n.t('Certificate requested in change {number}', { number: value.operation }) : value.name;
};
const nothing = (label: TranslationKey): Format => (value, i18n) => value === null || (Array.isArray(value) && !value.length) ? i18n.t(label) : plain(value, i18n);
function choice<Value extends string>(choices: Choices<Value>): Format {
  const labels = new Map<string, TranslationKey>(Object.entries<TranslationKey>(choices));
  return (value, i18n) => {
    const label = typeof value === 'string' ? labels.get(value) : undefined;
    return label ? i18n.t(label) : plain(value, i18n);
  };
}
const quantity: Format = (value, i18n) => typeof value === 'number' ? i18n.number(value) : plain(value, i18n);
const bytes: Format = (value, i18n) => typeof value === 'number' ? `${i18n.number(value)} (${i18n.number(value / 1_048_576, { maximumFractionDigits: 2 })} MiB)` : plain(value, i18n);
const level: Format = (value, i18n) => value === null ? i18n.t('Follow the global level') : typeof value === 'number' ? i18n.t('Level {value1}', { value1: value }) : plain(value, i18n);
const threshold: Format = (value, i18n) => {
  const preset = thresholdPresets.find(([points]) => points === value);
  return preset ? i18n.t(preset[1]) : plain(value, i18n);
};
const categories: Format = (value, i18n) => Array.isArray(value) && value.length ? value.map(key => {
  const category = wafCategories.find(item => item.key === key);
  return category ? i18n.t(category.name) : key;
}) : plain(value, i18n);
const countries: Format = (value, i18n) => {
  if (!Array.isArray(value) || !value.length) return plain(value, i18n);
  let names: Intl.DisplayNames | null = null;
  try { names = new Intl.DisplayNames([i18n.locale()], { type: 'region' }); } catch { }
  return value.map(code => {
    try { return `${names?.of(code) ?? code} (${code})`; } catch { return code; }
  });
};
const enabled: Format = (value, i18n) => typeof value === 'boolean' ? i18n.t(value ? 'Enabled' : 'Disabled') : plain(value, i18n);

const scheme = choice<RedirectionHost['forwardScheme']>({ auto: 'Auto', http: 'HTTP', https: 'HTTPS' });
const wafMode = choice<WafMode>({ off: 'Off', detect: 'Detect', block: 'Block' });
const remediation = choice<WafRemediation>({ ban: 'Ban', captcha: 'Captcha' });
const headerPreset = choice<HeaderPreset>({ basic: 'Basic', strict: 'Strict', custom: 'Custom CSP' });
const geoMode = choice<GeoMode>({ off: 'Off', allow: 'Allow selected countries', deny: 'Deny selected countries' });
const rateLimit = choice<RateLimitPreset>({
  off: 'Off', relaxed: 'Relaxed · 30 req/s · 50 connections', standard: 'Standard · 10 req/s · 20 connections', strict: 'Strict · 3 req/s · 10 connections',
});
const failureAction = choice<SecuritySettings['appsecFailureAction']>({ passthrough: 'Pass through', deny: 'Deny' });
const challenge = choice<NonNullable<Certificate['challenge']>>({ 'http-01': 'HTTP challenge', 'dns-01': 'DNS challenge (Cloudflare)' });
const keyType = choice<NonNullable<Certificate['keyType']>>({ ec256: 'ECDSA P-256', ec384: 'ECDSA P-384', rsa2048: 'RSA 2048', rsa4096: 'RSA 4096' });

export const fieldTexts: Readonly<Record<ProposalFieldName, { readonly label: TranslationKey; readonly format: Format; readonly code?: true }>> = {
  domainNames: { label: 'Domain names', format: plain, code: true },
  forwardScheme: { label: 'Scheme', format: scheme },
  forwardHost: { label: 'Forward host', format: plain, code: true },
  forwardPort: { label: 'Forward port', format: plain, code: true },
  forwardDomainName: { label: 'Forward domain', format: plain, code: true },
  forwardHttpCode: { label: 'HTTP code', format: plain, code: true },
  preservePath: { label: 'Preserve path', format: plain },
  certificateId: { label: 'Certificate', format: nothing('None — HTTP only') },
  sslForced: { label: 'Force SSL', format: plain },
  http3: { label: 'HTTP/3', format: plain },
  hstsEnabled: { label: 'HSTS', format: plain },
  hstsSubdomains: { label: 'HSTS subdomains', format: plain },
  hstsPreload: { label: 'HSTS preload', format: plain },
  allowWebsocketUpgrade: { label: 'Websockets', format: plain },
  cachingEnabled: { label: 'Cache assets', format: plain },
  accessListId: { label: 'Access list', format: nothing('Public — anyone can reach it') },
  enabled: { label: 'Status', format: enabled },
  wafMode: { label: 'WAF mode', format: wafMode },
  wafRemediation: { label: 'Remediation', format: remediation },
  wafBodyInspection: { label: 'Inspect request bodies', format: plain },
  wafParanoiaLevel: { label: 'Strictness', format: level },
  wafDisabledCategories: { label: 'Attack categories not checked', format: categories },
  wafAnomalyThreshold: { label: 'Blocking threshold', format: threshold },
  headerPreset: { label: 'Header preset', format: headerPreset },
  geoMode: { label: 'GeoIP mode', format: geoMode },
  geoCountries: { label: 'Countries (ISO 3166-1)', format: countries },
  rateLimitPreset: { label: 'Rate-limit preset', format: rateLimit },
  locations: { label: 'Custom locations', format: plain, code: true },
  incomingPort: { label: 'Incoming port', format: plain, code: true },
  forwardingHost: { label: 'Destination host', format: plain, code: true },
  forwardingPort: { label: 'Destination port', format: plain, code: true },
  tcpForwarding: { label: 'TCP', format: plain },
  udpForwarding: { label: 'UDP', format: plain },
  allowedSources: { label: 'Allowed sources', format: nothing('Any source'), code: true },
  crowdsecBans: { label: 'Apply CrowdSec bans', format: plain },
  healthCheck: { label: 'Health check', format: plain },
  healthCheckPath: { label: 'Check path', format: plain, code: true },
  ruleId: { label: 'Rule ID', format: nothing('All CRS rules'), code: true },
  ruleName: { label: 'Rule name', format: plain, code: true },
  path: { label: 'Path prefix', format: plain, code: true },
  target: { label: 'Parameter', format: plain, code: true },
  paranoiaLevel: { label: 'Paranoia level', format: level },
  appsecFailureAction: { label: 'AppSec failure action', format: failureAction },
  appsecBodyLimitBytes: { label: 'Body inspection limit (bytes)', format: bytes },
  logEnabled: { label: 'Record connections', format: plain },
  logRetentionDays: { label: 'Keep connection records for (days)', format: quantity },
  logMaxTotalMiB: { label: 'Size limit of connection records (MiB)', format: quantity },
  autoUpdateHubRules: { label: 'Automatically apply hub rules', format: plain },
  autoUpdateGeoip: { label: 'Automatically apply GeoIP updates', format: plain },
  autoUpdateCloudflare: { label: 'Automatically apply Cloudflare ranges', format: plain },
  autoUpdateIpsRules: { label: 'Automatically apply IPS rules', format: plain },
  address: { label: 'Address / CIDR', format: plain, code: true },
  challenge: { label: 'Challenge', format: challenge },
  dnsCredentialId: { label: 'DNS credential', format: plain },
  keyType: { label: 'Key type', format: keyType },
};
