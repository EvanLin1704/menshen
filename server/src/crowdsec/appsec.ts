import { DomainName, IdSchema, SecuritySettingsSchema, WafExclusionsSchema, WafModeSchema, WafRemediationSchema, proxySecurityFields, z } from "@npc/shared";
import type { SecuritySettings, WafExclusion } from "@npc/shared";
import type { HostModel } from "../nginx/model";
import type { FileSystem } from "../adapters/fs";
import { atomicText } from "./files";
import { yaml } from "./config";
import { CRS_LEVEL_2_RULES, CrsRuleSchema } from "./crs-catalogue";
import type { CrsRule } from "./crs-catalogue";
import { CRS_TUNING_START } from "./crs-layout";

export type AppsecModel = Pick<HostModel, "proxyHosts" | "redirectionHosts" | "deadHosts"> & { exclusions: WafExclusion[] };
type Hook = { filter?: string; apply: string[] };
const allowedMethods = "GET HEAD POST OPTIONS PUT PATCH DELETE PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK REPORT";
const allowedContentTypes = "|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/cloudevents+json| |application/cloudevents-batch+json| |text/plain| |application/octet-stream| |application/offset+octet-stream| |application/x-git-upload-pack-request| |application/x-git-receive-pack-request| |application/csp-report| |application/reports+json| |application/x-ndjson|";
const jsonType = "^application/(?:[^;[:space:]]+[+])?json";
const largeJson: Hook = { filter: `Lower(req.Header.Get("Content-Type")) matches ${JSON.stringify(jsonType)} && len(req.URL.RawQuery) < 1000`,
  apply: ["AllowProtocolError(ProtocolErrorTooManyArgs)"] };
const literal = (value: string) => JSON.stringify(value);
export function hostFilter(names: string[], allNames: string[]): string {
  const host = 'Lower(TrimSuffix(Split(req.Host, ":")[0], "."))';
  return names.map((name) => {
    const domain = DomainName.parse(name);
    if (!domain.startsWith("*.")) return `${host} == ${literal(domain)}`;
    const moreSpecific = allNames.filter((candidate) => candidate !== domain && candidate.endsWith(domain.slice(1)));
    const base = `${host} endsWith ${literal(domain.slice(1))}`;
    return moreSpecific.length ? `${base} && !(${moreSpecific.map((candidate) => candidate.startsWith("*.") ?
      `${host} endsWith ${literal(candidate.slice(1))}` : `${host} == ${literal(candidate)}`).join(" || ")})` : base;
  }).map((filter) => `(${filter})`).join(" || ");
}
const tuningSchema = z.object({ wafParanoiaLevel: proxySecurityFields.wafParanoiaLevel,
  wafDisabledCategories: proxySecurityFields.wafDisabledCategories, wafAnomalyThreshold: proxySecurityFields.wafAnomalyThreshold });
function allHosts(model: AppsecModel) { return [...model.proxyHosts, ...model.redirectionHosts, ...model.deadHosts]; }
function enabledNames(model: AppsecModel, settings: SecuritySettings): string[] {
  const names = allHosts(model).filter((host) => z.boolean().parse(host.enabled)).flatMap((host) => host.domainNames.map((name) => DomainName.parse(name)));
  if (settings.adminHost.enabled && settings.adminHost.domainName) names.push(settings.adminHost.domainName);
  return names;
}
export function maximumParanoia(model: AppsecModel, settings: SecuritySettings): number {
  const global = SecuritySettingsSchema.parse(settings).paranoiaLevel;
  const levels = allHosts(model).filter((host) => z.boolean().parse(host.enabled) && WafModeSchema.parse(host.wafMode) !== "off")
    .map((host) => "wafParanoiaLevel" in host ? tuningSchema.parse(host).wafParanoiaLevel ?? global : global);
  return levels.length ? Math.max(...levels) : global;
}
export function renderAppsecConfig(model: AppsecModel, input: SecuritySettings, catalogue: readonly CrsRule[] = []): string {
  const settings = SecuritySettingsSchema.parse(input);
  const exclusions = WafExclusionsSchema.parse(model.exclusions);
  const hosts = allHosts(model);
  const allNames = enabledNames(model, settings);
  const maximum = maximumParanoia(model, settings);
  const rules = z.array(CrsRuleSchema).max(10000).parse(catalogue);
  const aboveLevel = (rule: CrsRule, level: number) => rule.paranoia > level && (level < maximum || CRS_LEVEL_2_RULES.has(rule.id));
  const inband: Hook[] = [];
  const common: Hook[] = [largeJson];
  const captcha: Hook[] = [];
  const outofband: Hook[] = [];
  const outRemovals: Hook[] = [];
  for (const host of hosts) {
    if (!z.boolean().parse(host.enabled)) continue;
    const filter = `(${hostFilter(z.array(DomainName).min(1).max(100).parse(host.domainNames), allNames)})`;
    const mode = WafModeSchema.parse(host.wafMode);
    if (mode === "off") { common.push({ filter, apply: ['SkipProcessing("npc off mode")'] }); continue; }
    if (mode === "detect") {
      inband.push({ filter, apply: ['SkipProcessing("npc detect mode")'] });
      outofband.push({ filter, apply: ["SendAlert()"] });
    }
    if ("wafBodyInspection" in host && !z.boolean().parse(host.wafBodyInspection)) common.push({ filter, apply: ["DisableBodyInspection()"] });
    if ("wafRemediation" in host) {
      const tuning = tuningSchema.parse(host);
      const effective = tuning.wafParanoiaLevel ?? settings.paranoiaLevel;
      if (!rules.length && (effective < maximum || tuning.wafDisabledCategories.length)) throw new Error("CRS catalogue required for host rule removals");
      const removals = rules.filter((rule) => aboveLevel(rule, effective) || tuning.wafDisabledCategories.includes(rule.category));
      if (removals.length) {
        const ids = [...new Set(removals.map((rule) => rule.id))].sort((a, b) => Number(a) - Number(b));
        inband.push({ filter, apply: ids.map((id) => `RemoveInBandRuleByID(${id})`) });
        if (mode === "detect") outRemovals.push({ filter, apply: ids.map((id) => `RemoveOutBandRuleByID(${id})`) });
      }
      if (WafRemediationSchema.parse(host.wafRemediation) === "captcha") captcha.push({ filter, apply: ['SetRemediation("captcha")'] });
      for (const exclusion of exclusions.filter((entry) => entry.proxyHostId === host.id)) {
        if (exclusion.kind === "path") common.push({ filter: `${filter} && req.URL.Path startsWith ${literal(exclusion.value)}`,
          apply: ['SkipProcessing("npc path exclusion")'] });
        else if (exclusion.kind !== "target") inband.push({ filter, apply: [exclusion.kind === "rule_id" ? `RemoveInBandRuleByID(${exclusion.value})` : `RemoveInBandRuleByName(${literal(exclusion.value)})`] });
      }
    } else {
      if (!rules.length && settings.paranoiaLevel < maximum) throw new Error("CRS catalogue required for host rule removals");
      const ids = rules.filter((rule) => aboveLevel(rule, settings.paranoiaLevel)).map((rule) => rule.id);
      if (ids.length) {
        inband.push({ filter, apply: ids.map((id) => `RemoveInBandRuleByID(${id})`) });
        if (mode === "detect") outRemovals.push({ filter, apply: ids.map((id) => `RemoveOutBandRuleByID(${id})`) });
      }
    }
  }
  const ruleNames = ["crowdsecurity/base-config", "crowdsecurity/vpatch-*", "crowdsecurity/generic-*", "crowdsecurity/crs"];
  return yaml({ name: "npc/main", default_remediation: "ban", default_pass_action: "allow",
    blocked_http_code: 403, passed_http_code: 200, inband_rules: ruleNames, outofband_rules: ruleNames,
    on_load: [{ apply: [`SetMaxBodySize(${settings.appsecBodyLimitBytes})`, 'SetBodySizeExceededAction("allow")'] }],
    pre_eval: common, inband: { pre_eval: inband, on_match: captcha },
    outofband: { ...(outRemovals.length ? { pre_eval: outRemovals } : {}), ...(outofband.length ? { on_match: outofband } : {}) },
  });
}
export function secLangHostConditions(names: string[], allNames: string[]): { pattern: string; except: string | null }[] {
  const validated = allNames.map((name) => DomainName.parse(name));
  const pattern = (domains: string[]) => `^(?:${domains.map((name) => {
    const domain = DomainName.parse(name);
    return domain.startsWith("*.") ? `[^:]*[.]${domain.slice(2).replaceAll(".", "[.]")}` : domain.replaceAll(".", "[.]");
  }).join("|")})[.]?(?::.*)?$`;
  return names.map((name) => {
    const domain = DomainName.parse(name);
    const moreSpecific = domain.startsWith("*.") ? validated.filter((candidate) => candidate !== domain && candidate.endsWith(domain.slice(1))) : [];
    return { pattern: pattern([domain]), except: moreSpecific.length ? pattern(moreSpecific) : null };
  });
}
export function renderCrsSetup(base: string, settings: SecuritySettings, model?: AppsecModel): string {
  settings = SecuritySettingsSchema.parse(settings);
  const level = model ? maximumParanoia(model, settings) : settings.paranoiaLevel;
  let tuning = "";
  if (model) {
    const exclusions = WafExclusionsSchema.parse(model.exclusions);
    const names = enabledNames(model, settings);
    let id = 9000100;
    for (const host of [...model.proxyHosts].sort((a, b) => a.id - b.id)) {
      IdSchema.parse(host.id);
      if (!z.boolean().parse(host.enabled) || WafModeSchema.parse(host.wafMode) === "off") continue;
      const policy = tuningSchema.parse(host), actions: string[] = [];
      if (policy.wafAnomalyThreshold !== null) actions.push(`setvar:tx.inbound_anomaly_score_threshold=${policy.wafAnomalyThreshold}`);
      for (const exclusion of exclusions.filter((item) => item.proxyHostId === host.id && item.kind === "target").sort((a, b) => a.id - b.id)) {
        if (exclusion.kind === "target") actions.push(exclusion.ruleId === null ? `ctl:ruleRemoveTargetByTag=OWASP_CRS;${exclusion.target}` :
          `ctl:ruleRemoveTargetById=${exclusion.ruleId};${exclusion.target}`);
      }
      if (!actions.length) continue;
      for (const condition of secLangHostConditions([...host.domainNames].sort(), names)) {
        if (id > 9999999) throw new Error("CRS host tuning rule id block exhausted");
        const prefix = `SecRule REQUEST_HEADERS:Host "@rx ${condition.pattern}" "id:${id++},phase:1,pass,nolog,t:none,t:lowercase`;
        tuning += condition.except ? `${prefix},chain"\n  SecRule REQUEST_HEADERS:Host "!@rx ${condition.except}" "t:none,t:lowercase,${actions.join(",")}"\n` :
          `${prefix},${actions.join(",")}"\n`;
      }
    }
  }
  return base + `${CRS_TUNING_START}${level},setvar:tx.detection_paranoia_level=${level}"\n` +
    `SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=${allowedMethods}'"\n` +
    `SecAction "id:900220,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type=${allowedContentTypes}'"\n` +
    `SecRule REQUEST_HEADERS:Content-Type "@rx ${jsonType}" "id:9000010,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=JSON"\n` + tuning;
}
export async function applyAppsec(deps: { files: FileSystem; path: string; content: string;
  additional?: ReadonlyMap<string, string>; validate?: () => Promise<boolean>;
  reload: () => Promise<boolean>; healthy: () => Promise<boolean> }): Promise<"applied" | "unchanged"> {
  const entries = new Map([[deps.path, deps.content], ...(deps.additional ?? [])]);
  const before = new Map([...entries].map(([path]) => [path, deps.files.exists(path) ? deps.files.readText(path) : null]));
  if ([...entries].every(([path, content]) => before.get(path) === content)) return "unchanged";
  let signalled = false;
  try {
    for (const [path, content] of entries) atomicText(deps.files, path, content);
    if (deps.validate && !await deps.validate()) throw new Error("CrowdSec configuration rejected");
    signalled = await deps.reload();
    if (!signalled || !await deps.healthy()) throw new Error("CrowdSec AppSec reload did not become healthy within 10 seconds");
    return "applied";
  } catch (error) {
    for (const [path, content] of before) {
      if (content === null) deps.files.remove(path); else atomicText(deps.files, path, content);
    }
    if (signalled && (!await deps.reload() || !await deps.healthy())) throw new Error("CrowdSec AppSec rollback health check failed");
    throw error;
  }
}
