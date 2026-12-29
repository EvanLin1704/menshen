import { SeveritySchema, severityLabel } from '@npc/shared';
import { translate } from './i18n';
import type { Language, TranslationKey } from './i18n';

const labels = new Map<string, TranslationKey>(Object.entries({
  name: 'Name', email: 'Email address', password: 'Password', confirmation: 'Confirm password', setupCode: 'Setup code',
  currentPassword: 'Current password', newPassword: 'New password', code: 'Authentication code', recoveryCode: 'Recovery code',
  passphrase: 'Backup passphrase', repeatPassphrase: 'Repeat passphrase', role: 'Role', isDisabled: 'Disabled',
  expiresAt: 'Expiry', until: 'Expiry', scopes: 'Scopes', note: 'Note', value: 'Value', kind: 'Kind', type: 'Type',
  domainNames: 'Domain names', domainName: 'Domain name', forwardHost: 'Forward host', forwardPort: 'Forward port',
  forwardingHost: 'Destination host', forwardingPort: 'Destination port', incomingPort: 'Incoming port', forwardDomainName: 'Forward domain',
  forwardScheme: 'Forward scheme', certificateId: 'Certificate', clientCaCertificateId: 'Client CA', accessListId: 'Access list',
  forwardHttpCode: 'HTTP code', enabled: 'Enabled', advancedConfig: 'Advanced config', locations: 'Custom locations', path: 'Path',
  allowedSources: 'Allowed sources', crowdsecBans: 'Apply CrowdSec bans', forwardAuthUrl: 'Forward-auth URL', customCsp: 'Custom CSP', geoCountries: 'Countries (ISO 3166-1)', geoMode: 'GeoIP mode',
  healthCheck: 'Health check', healthCheckPath: 'Check path',
  wafMode: 'WAF mode', wafRemediation: 'Remediation', wafParanoiaLevel: 'Strictness', wafDisabledCategories: 'Attack categories checked', wafAnomalyThreshold: 'Blocking threshold',
  ruleId: 'Rule ID', target: 'Parameter', rateLimitPreset: 'Rate-limit preset', headerPreset: 'Header preset',
  auth: 'Basic-auth users', username: 'Username', clients: 'Client rules', address: 'Address / CIDR', directive: 'Directive',
  certificatePem: 'Certificate PEM', privateKeyPem: 'Private key PEM', chainPem: 'Chain PEM (optional)', dnsCredentialId: 'DNS credential',
  apiToken: 'API token', keyType: 'Key type', provider: 'Provider', certificate: 'Certificate',
  security: 'Security', paranoiaLevel: 'Paranoia level', appsecFailureAction: 'AppSec failure action', appsecBodyLimitBytes: 'Body inspection limit (bytes)',
  captcha: 'Captcha', siteKey: 'Site key', captchaSecretKey: 'Secret key (write-only)', consoleEnrolKey: 'Console enrolment key (write-only)',
  manual: 'Manual IPs / CIDRs', allowCidrs: 'Allowed IPs / CIDRs', adminHost: 'Admin host', geoip: 'GeoIP', trustedProxies: 'Trusted proxies',
  nginx: 'nginx', defaultSite: 'Default site', mode: 'Default site', redirectUrl: 'Redirect URL', publicHttpsPort: 'Public HTTPS port',
  acme: 'ACME certificates', directoryUrl: 'Directory URL', caBundlePath: 'CA bundle path', profile: 'Profile', tosAcceptedAt: 'ACME certificates',
  general: 'General', language: 'Language',
  from: 'From', to: 'To', actor: 'Actor', action: 'Action', objectType: 'Object type', scenario: 'Scenario', ip: 'Source IP', origin: 'Origin', reason: 'Reason', duration: 'Duration',
  checkEveryHours: 'Check interval (hours)', hubHour: 'Hub update hour (instance local time)', manifestUrl: 'Release manifest URL (optional)',
  githubTokenValue: 'GitHub token (write-only)', nvdApiKeyValue: 'NVD API key (write-only)', autoApply: 'Checks and automatic data updates',
  host: 'Host', port: 'Port', chatId: 'Chat ID', threadId: 'Thread ID', secret: 'Credentials', threshold: 'Threshold', defaultThreshold: 'Default threshold',
  digestHour: 'Digest hour', quietFrom: 'Quiet hours from', quietTo: 'Quiet hours to', routing: 'Event routing', channelId: 'Channel',
} satisfies Record<string, TranslationKey>));
export function fieldLabel(path: string, language: Language): string {
  for (const part of path.split('.').reverse()) {
    const severity = SeveritySchema.safeParse(part);
    if (severity.success) return severityLabel(severity.data, language);
    const label = labels.get(part);
    if (label) return translate(label, language);
  }
  return translate('Form', language);
}
