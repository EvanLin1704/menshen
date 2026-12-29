import { AlertPageSchema, AlertQuerySchema, AlertSchema, CountryCode, DomainNames, Hostname, IdSchema, WafTarget, z } from "@npc/shared";
import type { AlertQuery } from "@npc/shared";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { CliAlertsSchema, Cscli } from "../crowdsec/cscli";
import { CscliOutputLimitError } from "../crowdsec/cscli";
import { readSecuritySettings } from "../settings";
import { page, timestamp } from "./common";

type AlertRow = z.infer<typeof CliAlertsSchema>[number];
type HostRef = { kind: "proxy" | "redirection" | "dead"; id: number };
type HostIdentity = { hostId: number | null; hostName: string | null; ref: HostRef | null };
const unknownHost: HostIdentity = { hostId: null, hostName: null, ref: null };
export interface AlertEvidence {
  id: number; at: string; sourceIp: string; sourceCountry: string | null; host: HostRef | null; method: string; uri: string;
  blocked: boolean; score: number | null; rules: { name: string; targets: string[]; elsewhere: boolean }[];
}

function requestedHost(value: string): string | null {
  if (value.length > 260) return null;
  const [hostname, port, ...extra] = value.split(":");
  if (!hostname || /[^A-Za-z0-9.-]/.test(hostname) || extra.length) return null;
  if (port !== undefined && (!port || port.length > 5 || /[^0-9]/.test(port) || Number(port) < 1 || Number(port) > 65535)) return null;
  const name = Hostname.safeParse(hostname.toLowerCase().replace(/\.$/, ""));
  return name.success ? name.data : null;
}

function hostResolver(db: DatabaseConnection) {
  const exact = new Map<string, HostIdentity>();
  const wildcard = new Map<string, HostIdentity>();
  const add = (name: string, identity: HostIdentity) => {
    const entries = name.startsWith("*.") ? wildcard : exact;
    entries.set(name, entries.has(name) ? unknownHost : identity);
  };
  const rows = db.query(`SELECT id, domain_names, 'proxy' AS kind FROM proxy_hosts WHERE enabled = 1
    UNION ALL SELECT id, domain_names, 'redirection' AS kind FROM redirection_hosts WHERE enabled = 1
    UNION ALL SELECT id, domain_names, 'dead' AS kind FROM dead_hosts WHERE enabled = 1`);
  for (const row of rows) {
    const names = DomainNames.parse(JSON.parse(z.string().parse(row.domain_names)) as unknown);
    const ref = { kind: z.enum(["proxy", "redirection", "dead"]).parse(row.kind), id: IdSchema.parse(row.id) };
    const identity = ref.kind === "proxy" ? { hostId: ref.id, hostName: names[0]!, ref } : { ...unknownHost, ref };
    for (const name of names) add(name, identity);
  }
  const admin = readSecuritySettings(db).adminHost;
  if (admin.enabled && admin.domainName) add(admin.domainName, unknownHost);
  return (value: string): HostIdentity => {
    const name = requestedHost(value);
    if (!name) return unknownHost;
    const direct = exact.get(name);
    if (direct) return direct;
    for (let dot = name.indexOf("."); dot >= 0; dot = name.indexOf(".", dot + 1)) {
      const match = wildcard.get(`*${name.slice(dot)}`);
      if (match) return match;
    }
    return unknownHost;
  };
}

export function createAlerts(cscli: Cscli, db?: DatabaseConnection, now: () => Date = () => new Date()) {
  const fetchRows = async (query: AlertQuery) => {
    const at = now().getTime();
    const since = query.from === undefined ? 0 : Math.ceil((at - Date.parse(query.from)) / 1000) + 1;
    const until = query.to === undefined ? 0 : Math.floor((at - Date.parse(query.to)) / 1000) - 1;
    const filters = { ...(since > 0 ? { sinceSeconds: since } : {}), ...(until > 0 ? { untilSeconds: until } : {}),
      ...(query.ip === undefined ? {} : { ip: query.ip }), ...(query.scenario === undefined ? {} : { scenario: query.scenario }) };
    let limit = 500;
    const rows = await cscli.alertsQuery({ limit, ...filters }).catch((error: unknown) => {
      if (!(error instanceof CscliOutputLimitError)) throw error;
      limit = 100;
      return cscli.alertsQuery({ limit, ...filters });
    });
    return { rows, limit };
  };
  const reader = () => {
    const resolve = db ? hostResolver(db) : () => unknownHost;
    return (row: AlertRow) => {
      const metadata = new Map(row.meta?.map((item) => [item.key, item.value]));
      const values = (key: string): string[] => {
        const raw = metadata.get(key);
        if (!raw) return [];
        try { return z.array(z.string()).max(1000).parse(JSON.parse(raw) as unknown); } catch { return [raw]; }
      };
      const eventMeta = row.events?.flatMap((event) => event.meta) ?? [];
      let identity: HostIdentity = unknownHost;
      const targets = row.events?.map((event) => event.meta.filter((meta) => meta.key === "target_fqdn" || meta.key === "target_host")) ?? [];
      if (targets.length && targets.every((values) => values.length > 0)) {
        const matches = targets.flat().map((target) => resolve(target.value));
        const first = matches[0]!;
        if (first.ref && matches.every((match) => match.ref?.kind === first.ref!.kind && match.ref.id === first.ref!.id)) identity = first;
      }
      const rules = [...new Set([...values("name"), ...eventMeta.filter((meta) => meta.key === "rule_name").map((meta) => meta.value)])];
      const uri = (values("target_uri")[0] ?? eventMeta.find((item) => item.key === "uri" || item.key === "target_uri")?.value ?? "").slice(0, 8192);
      const country = CountryCode.safeParse(row.source.cn);
      return { identity, rules, uri, method: values("method")[0] ?? "GET", appsec: rules.length > 0 || metadata.has("target_uri"),
        sourceIp: (row.source.ip || row.source.value)?.split("/")[0], sourceCountry: country.success ? country.data : null };
    };
  };
  const window = async (query: AlertQuery) => {
    const { rows, limit } = await fetchRows(query);
    const read = reader();
    const items = rows.map((row) => {
      const { identity, rules, uri, method, appsec, sourceIp, sourceCountry } = read(row);
      const matchedTargets = new Set<string>();
      for (const event of row.events ?? []) {
        if (!event.meta.some((meta) => meta.key === "rule_name" && /^native_rule:[1-9][0-9]{0,6}$/.test(meta.value))) continue;
        for (const meta of event.meta.filter((meta) => meta.key === "matched_zones")) for (const zone of meta.value.split(",")) {
          const target = WafTarget.safeParse(zone.replace(".", ":"));
          if (target.success) matchedTargets.add(target.data);
        }
      }
      return AlertSchema.parse({ id: row.id, scenario: row.scenario.slice(0, 200), sourceIp, sourceCountry,
        hostId: identity.hostId, hostName: identity.hostName, matchedTarget: matchedTargets.size === 1 ? [...matchedTargets][0]! : null,
        createdAt: timestamp(row.created_at ?? row.start_at),
        eventsCount: row.events_count, decisionsCount: row.decisions?.length ?? 0,
        appsec: appsec ? { matchedRules: rules.filter(Boolean).slice(0, 1000).map((rule) => rule.slice(0, 200)), uri, method } : null });
    }).sort((a, b) => b.id - a.id);
    return { items: items.filter((item) =>
      (query.scenario === undefined || item.scenario === query.scenario) && (query.ip === undefined || item.sourceIp === query.ip) &&
      (query.from === undefined || Date.parse(item.createdAt) >= Date.parse(query.from)) &&
      (query.to === undefined || Date.parse(item.createdAt) <= Date.parse(query.to))), truncated: rows.length === limit };
  };
  const evidence = async (query: AlertQuery): Promise<{ items: AlertEvidence[]; truncated: boolean }> => {
    const { rows, limit } = await fetchRows(query);
    const read = reader();
    const items = rows.flatMap((row): AlertEvidence[] => {
      const facts = read(row);
      if (!facts.appsec || !facts.sourceIp) return [];
      const rules = new Map(facts.rules.filter(Boolean).slice(0, 1000).map((name) => [name.slice(0, 200), { targets: new Set<string>(), elsewhere: false }]));
      for (const event of row.events ?? []) {
        const zones = event.meta.filter((meta) => meta.key === "matched_zones").flatMap((meta) => meta.value.split(","));
        for (const meta of event.meta.filter((meta) => meta.key === "rule_name")) {
          const rule = rules.get(meta.value.slice(0, 200));
          if (rule) for (const zone of zones) {
            const target = WafTarget.safeParse(zone.replace(".", ":"));
            if (target.success) rule.targets.add(target.data); else rule.elsewhere = true;
          }
        }
      }
      const score = /\banomaly: ([0-9]{1,6}),/.exec(row.scenario);
      return [{ id: row.id, at: timestamp(row.start_at ?? row.created_at), sourceIp: facts.sourceIp, sourceCountry: facts.sourceCountry, host: facts.identity.ref,
        method: facts.method, uri: facts.uri, blocked: !(row.message ?? "").startsWith("WAF out-of-band") && !row.scenario.startsWith("anomaly score out-of-band"),
        score: score ? Number(score[1]) : null,
        rules: [...rules].map(([name, rule]) => ({ name, targets: [...rule.targets], elsewhere: rule.elsewhere || !rule.targets.size })) }];
    }).sort((a, b) => b.id - a.id);
    return { items: items.filter((item) => (query.ip === undefined || item.sourceIp === query.ip) &&
      (query.from === undefined || Date.parse(item.at) >= Date.parse(query.from)) &&
      (query.to === undefined || Date.parse(item.at) <= Date.parse(query.to))), truncated: rows.length === limit };
  };
  return { window: (input: AlertQuery) => window(AlertQuerySchema.parse(input)), evidence: (input: AlertQuery) => evidence(AlertQuerySchema.parse(input)),
    all: async () => (await window({ page: 1, perPage: 100 })).items, async list(input: AlertQuery) {
    const query = AlertQuerySchema.parse(input);
    const result = await window(query);
    return AlertPageSchema.parse({ ...page(result.items, query), truncated: result.truncated });
  } };
}
