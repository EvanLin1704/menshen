import type { WafCategoryKey, WafCatalogue } from '@npc/shared';
import type { TranslationKey } from '../core/i18n/i18n';

export interface WafCategoryInfo { readonly key: WafCategoryKey; readonly name: TranslationKey; readonly summary: TranslationKey; }

export const wafCategories: readonly WafCategoryInfo[] = [
  { key: 'method', name: 'Request method limits', summary: 'Allows only common HTTP methods and blocks unusual ones.' },
  { key: 'scanner', name: 'Scanner detection', summary: 'Recognises vulnerability scanners such as Nikto and sqlmap.' },
  { key: 'protocol', name: 'Protocol checks', summary: 'Missing headers, odd lengths or encodings, and forbidden file extensions.' },
  { key: 'protocol-attack', name: 'Protocol attacks', summary: 'HTTP request smuggling, response splitting and header injection.' },
  { key: 'multipart', name: 'Upload format attacks', summary: 'Abusing the file upload (multipart) format to slip past the checks.' },
  { key: 'lfi', name: 'Local file reading', summary: 'Path traversal with ../ to read server files such as /etc/passwd.' },
  { key: 'rfi', name: 'Remote file inclusion', summary: 'Making the website load malicious code from elsewhere.' },
  { key: 'rce', name: 'Remote command execution', summary: 'System commands smuggled into parameters, Shellshock.' },
  { key: 'php', name: 'PHP injection', summary: 'Injected PHP code and dangerous PHP functions.' },
  { key: 'generic', name: 'Generic code injection', summary: 'Node.js, Ruby and Perl code injection, SSRF and similar.' },
  { key: 'xss', name: 'Cross-site scripting (XSS)', summary: 'Planting malicious JavaScript in web pages.' },
  { key: 'sqli', name: 'SQL injection', summary: 'Tampering with database queries to steal or destroy data.' },
  { key: 'fixation', name: 'Session fixation', summary: 'Forcing visitors onto a login session chosen by the attacker.' },
  { key: 'java', name: 'Java attacks', summary: 'Java deserialization, Log4Shell and similar.' },
];
export function wafCategory(key: WafCategoryKey): WafCategoryInfo | undefined { return wafCategories.find(item => item.key === key); }

export const paranoiaLevels: readonly (readonly [number, TranslationKey])[] = [
  [1, 'Baseline rules with the fewest false positives.'], [2, 'More rules; occasional false positives.'],
  [3, 'Aggressive; expect to add exclusions.'], [4, 'Strictest; many false positives.'],
];

type RuleCounts = WafCatalogue['categories'][number]['rules'];
export function activeRules(rules: RuleCounts, level: number): number {
  return [rules.pl1, rules.pl2, rules.pl3, rules.pl4].slice(0, Math.max(0, Math.min(4, level))).reduce((sum, count) => sum + count, 0);
}
export function levelCounts(rules: RuleCounts): readonly (readonly [number, number])[] { return [[1, rules.pl1], [2, rules.pl2], [3, rules.pl3], [4, rules.pl4]]; }

export const thresholdPresets: readonly (readonly [number | null, TranslationKey])[] = [[null, 'Default (5)'], [10, 'Relaxed (10)'], [20, 'Very relaxed (20)']];
