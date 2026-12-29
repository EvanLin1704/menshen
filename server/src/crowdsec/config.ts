import { DomainName, SecuritySettingsSchema } from "@npc/shared";
import type { SecuritySettings } from "@npc/shared";

export const yaml = (value: unknown): string => JSON.stringify(value, null, 2) + "\n";
export function renderConfig(root: string, input: SecuritySettings): string {
  const settings = SecuritySettingsSchema.parse(input);
  return yaml({
    common: { daemonize: false, log_media: "stdout", log_level: "info", working_dir: root },
    config_paths: { config_dir: root, data_dir: `${root}/data`, hub_dir: `${root}/hub`,
      index_path: `${root}/hub/.index.json`, notification_dir: `${root}/notifications`,
      plugin_dir: "/usr/share/npc/crowdsec/plugins" },
    crowdsec_service: { acquisition_dir: `${root}/acquis.d`, parser_routines: 1 },
    cscli: { output: "json", color: "no" },
    db_config: { type: "sqlite", db_path: `${root}/data/crowdsec.db`, use_wal: true,
      flush: { max_items: 5000, max_age: "7d" } },
    api: { client: { credentials_path: `${root}/local_api_credentials.yaml` }, server: {
      listen_uri: "127.0.0.1:8085", profiles_path: `${root}/profiles.yaml`,
      console_path: `${root}/console.yaml`, trusted_ips: ["127.0.0.1", "::1"],
      ...(settings.communityBlocklist ? { online_client: { credentials_path: `${root}/online_api_credentials.yaml` } } : {}),
    } },
    prometheus: { enabled: false },
  });
}
const recordedOnly = ["crowdsecurity/appsec-native", "crowdsecurity/crowdsec-appsec-outofband"];
const wafScenario = (name: string, description: string, label: string, rule: { filter?: string; distinct: string; capacity: number; leakspeed: string }) =>
  [`${name.replace("/", "-")}.yaml`, yaml({ type: "leaky", format: 3.0, name, description,
    filter: `evt.Meta.log_type == 'appsec-block'${rule.filter ? ` && ${rule.filter}` : ""}`,
    distinct: rule.distinct, groupby: "evt.Meta.source_ip", capacity: rule.capacity, leakspeed: rule.leakspeed, blackhole: "1m",
    labels: { service: "http", confidence: 1, spoofable: 0, classification: ["attack.T1190"], label, behavior: "http:exploit", remediation: true } })] as const;
export const wafScenarios = new Map([
  wafScenario("npc/waf-probing", "The WAF blocked requests to more than 9 different addresses", "WAF probing",
    { distinct: "evt.Meta.target_host + Split(evt.Meta.target_uri, '?')[0]", capacity: 9, leakspeed: "30s" }),
  wafScenario("npc/waf-cve", "The WAF blocked attacks on 2 different known vulnerabilities", "Exploitation of known vulnerabilities",
    { filter: "any(evt.Appsec.GetNames(), {# startsWith 'crowdsecurity/vpatch-'})",
      distinct: "filter(evt.Appsec.GetNames(), {# startsWith 'crowdsecurity/vpatch-'})[0]", capacity: 1, leakspeed: "60s" }),
]);
export function renderProfiles(captchaHosts: string[]): string {
  const profile = (name: string, filter: string, type: string) => yaml({ name, filters: [filter],
    decisions: [{ type, duration: "4h" }], on_success: "break" });
  const automatic = `Alert.Remediation == true && !(Alert.GetScenario() in ${JSON.stringify(recordedOnly)})`;
  const names = JSON.stringify(captchaHosts.map((name) => DomainName.parse(name)));
  return (captchaHosts.length ? profile("npc_captcha", `${automatic} && Alert.GetScope() == "Ip" && any(Alert.Events, { ${["target_host", "target_fqdn"].map((key) => `Lower(Split(#.GetMeta("${key}"), ":")[0]) in ${names}`).join(" || ")} })`, "captcha") + "---\n" : "") +
    profile("npc_default", `${automatic} && Alert.GetScope() in ["Ip", "Range"]`, "ban");
}
