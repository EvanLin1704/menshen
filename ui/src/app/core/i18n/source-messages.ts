import type { Message, TranslationKey } from './i18n';

const formats: readonly [RegExp, TranslationKey, readonly string[]][] = [
  [/^Deleted host \(([^\r\n]+)\)$/, 'Deleted host ({id})', ['id']],
  [/^(.+) ([^\s]+) available$/, '{component} {version} available', ['component', 'version']],
  [/^This image ships ([^\s]+)\. (.*)$/, 'This image ships {version}. {url}', ['version', 'url']],
  [/^(.+) recovered$/, '{source} recovered', ['source']],
  [/^(.+) failed three checks$/, '{source} failed three checks', ['source']],
  [/^(nginx|crowdsec) restarted$/, '{process} restarted', ['process']],
  [/^(nginx|crowdsec) restarted \(crash loop\)$/, '{process} restarted (crash loop)', ['process']],
  [/^(nginx|crowdsec) restarted after exit ([^;]+); ([0-9]+) total restarts\.$/, '{process} restarted after exit {code}; {count} total restarts.', ['process', 'code', 'count']],
  [/^Certificate renewal failed: (.+)$/, 'Certificate renewal failed: {name}', ['name']],
  [/^Certificate expiring: (.+)$/, 'Certificate expiring: {name}', ['name']],
  [/^Certificate expires in (-?[0-9]+) days\.$/, 'Certificate expires in {count} days.', ['count']],
  [/^Failed login burst for (.+) from (.+)\.$/, 'Failed login burst for {email} from {address}.', ['email', 'address']],
  [/^(.+) signed in from (.+), unseen for this user in 30 days\.$/, '{email} signed in from {address}, unseen for this user in 30 days.', ['email', 'address']],
  [/^(.+) disabled TOTP\.$/, '{email} disabled TOTP.', ['email']],
  [/^Automatic (hub|geoip|cloudflare) update (applied|failed)$/, 'Automatic {job} update {status}', ['job', 'status']],
  [/^(hub|geoip|cloudflare) data updated to edition (.+)\.$/, '{job} data updated to edition {edition}.', ['job', 'edition']],
  [/^(hub|geoip|cloudflare) data updated\.$/, '{job} data updated.', ['job']],
  [/^([0-9]+) new decisions\. Blocks per host: (.*)\. Top banned sources: (.*)\.$/, '{count} new decisions. Blocks per host: {blocks}. Top banned sources: {sources}.', ['count', 'blocks', 'sources']],
];
export function sourceMessage(text: string): Message | null {
  for (const [pattern, key, names] of formats) {
    const match = pattern.exec(text);
    if (match) return { key, params: Object.fromEntries(names.map((name, index) => [name, (['job', 'status'].includes(name) || match.at(index + 1) === 'none') ? { key: match.at(index + 1) ?? '', params: {} } : match.at(index + 1)])) };
  }
  return null;
}
