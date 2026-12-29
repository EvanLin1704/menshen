import { expect, test } from "bun:test";
import { DomainName, WafExclusionInputSchema, WafTarget, z } from "@npc/shared";
import { proxyModel } from "../nginx/fixtures";
import { maximumParanoia, renderAppsecConfig, renderCrsSetup, secLangHostConditions } from "./appsec";
import type { CrsRule } from "./crs-catalogue";
import type { AppsecModel } from "./appsec";

test("CRS HTTP policy has the reserved SecActions, preserves defaults and has no duplicate ids", async () => {
  const seed = await Bun.file(new URL("./fixtures/crs-setup.conf", import.meta.url)).text();
  const result = renderCrsSetup(seed, proxyModel().settings.security);
  const ids = [...result.matchAll(/\bid:(\d+)/g)].map((match) => match[1]);
  expect(ids).toEqual(["900990", "900000", "900200", "900220", "9000010"]);
  expect(new Set(ids).size).toBe(ids.length);
  expect(result).toContain(`SecAction "id:900200,phase:1,pass,t:none,nolog,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE PROPFIND PROPPATCH MKCOL COPY MOVE LOCK UNLOCK REPORT'"`);
  expect(result).toContain(`SecAction "id:900220,phase:1,pass,t:none,nolog,setvar:'tx.allowed_request_content_type=|application/x-www-form-urlencoded| |multipart/form-data| |multipart/related| |text/xml| |application/xml| |application/soap+xml| |application/json| |application/cloudevents+json| |application/cloudevents-batch+json| |text/plain| |application/octet-stream| |application/offset+octet-stream| |application/x-git-upload-pack-request| |application/x-git-receive-pack-request| |application/csp-report| |application/reports+json| |application/x-ndjson|'"`);
});

const hook = z.object({ filter: z.string().optional(), apply: z.array(z.string()) });
const config = z.object({ on_load: z.array(hook), inband_rules: z.array(z.string()), outofband_rules: z.array(z.string()),
  inband: z.object({ pre_eval: z.array(hook) }), outofband: z.object({ on_match: z.array(hook).optional() }) });
for (const modes of [["block"], ["detect"], ["block", "detect", "off"]] as const) {
  test(`out-of-band SendAlert only matches detect hosts: ${modes.join(", ")}`, () => {
    const model = proxyModel(), base = model.proxyHosts[0]!;
    model.proxyHosts = modes.map((wafMode, i) => ({ ...base, id: i + 1, domainNames: [`${wafMode}.test`], wafMode }));
    model.proxyHosts.push({ ...base, id: 10, domainNames: ["disabled.test"], wafMode: "detect", enabled: false });
    const rendered = config.parse(JSON.parse(renderAppsecConfig({ ...model, exclusions: [] }, model.settings.security)) as unknown);
    const detect = rendered.inband.pre_eval.filter((entry) => entry.apply.includes('SkipProcessing("npc detect mode")'));
    expect(rendered.outofband.on_match).toEqual(detect.length ? detect.map(({ filter }) => ({ filter, apply: ["SendAlert()"] })) : undefined);
    for (const entry of rendered.outofband.on_match ?? []) {
      expect(entry.filter).toContain('"detect.test"');
      expect(entry.filter).not.toContain('"block.test"');
      expect(entry.filter).not.toContain('"disabled.test"');
    }
    expect(rendered.inband_rules).toContain("crowdsecurity/crs");
    expect(rendered.outofband_rules).toEqual(rendered.inband_rules);
    expect(rendered.on_load).toEqual([{ apply: ['SetMaxBodySize(1048576)', 'SetBodySizeExceededAction("allow")'] }]);
  });
}

const catalogue: CrsRule[] = [
  { id: "941100", category: "xss", paranoia: 1 }, { id: "941101", category: "xss", paranoia: 2 },
  { id: "942100", category: "sqli", paranoia: 1 }, { id: "942200", category: "sqli", paranoia: 3 },
  { id: "942400", category: "sqli", paranoia: 4 },
];
function tunedModel(): AppsecModel {
  const model = proxyModel(), base = model.proxyHosts[0]!;
  return { ...model, exclusions: [], proxyHosts: [
    { ...base, id: 1, domainNames: ["a.test"], wafMode: "block", wafParanoiaLevel: 1 },
    { ...base, id: 2, domainNames: ["b.test"], wafMode: "block", wafParanoiaLevel: 3 },
  ] };
}
const hooks = z.object({ inband: z.object({ pre_eval: z.array(hook) }),
  outofband: z.object({ pre_eval: z.array(hook).optional(), on_match: z.array(hook).optional() }) });
test("maximum effective paranoia excludes disabled/off hosts, supports lowering all hosts, and falls back globally", () => {
  const settings = proxyModel().settings.security, model = tunedModel();
  expect(maximumParanoia(model, settings)).toBe(3);
  expect(renderCrsSetup("", settings, model)).toContain("tx.detection_paranoia_level=3");
  model.proxyHosts[1]!.enabled = false; expect(maximumParanoia(model, settings)).toBe(1);
  model.proxyHosts[1]!.enabled = true; model.proxyHosts[1]!.wafMode = "off";
  expect(maximumParanoia(model, { ...settings, paranoiaLevel: 4 })).toBe(1);
  model.proxyHosts[0]!.wafParanoiaLevel = null; expect(maximumParanoia(model, { ...settings, paranoiaLevel: 2 })).toBe(2);
  model.proxyHosts = []; expect(maximumParanoia(model, { ...settings, paranoiaLevel: 4 })).toBe(4);
});
test("removals use ids, deduplicate categories and PL, group by host, and mirror detect out-of-band", () => {
  const settings = proxyModel().settings.security, model = tunedModel();
  model.proxyHosts[0]!.wafDisabledCategories = ["sqli"];
  for (const mode of ["block", "detect"] as const) {
    model.proxyHosts[0]!.wafMode = mode;
    const result = hooks.parse(JSON.parse(renderAppsecConfig(model, settings, catalogue)) as unknown);
    const removals = result.inband.pre_eval.filter((hook) => hook.apply.some((action) => action.startsWith("Remove")));
    expect(removals).toHaveLength(1);
    expect(removals[0]!.apply).toEqual(["RemoveInBandRuleByID(941101)", "RemoveInBandRuleByID(942100)", "RemoveInBandRuleByID(942200)", "RemoveInBandRuleByID(942400)"]);
    expect(removals[0]!.filter).toContain('"a.test"');
    expect(result.outofband.pre_eval).toEqual(mode === "block" ? undefined : [{ filter: removals[0]!.filter,
      apply: removals[0]!.apply.map((action) => action.replace("InBand", "OutBand")) }]);
  }
});
test("rules that block ordinary content run from level 2 only, in both phases and on every kind of host", () => {
  const settings = proxyModel().settings.security, base = proxyModel().proxyHosts[0]!;
  const rules: CrsRule[] = [{ id: "920420", category: "protocol", paranoia: 2 }, { id: "941310", category: "xss", paranoia: 2 }, { id: "941101", category: "xss", paranoia: 2 }];
  const removed = (level: number, wafMode: "block" | "detect", other?: number) => {
    const model: AppsecModel = { ...proxyModel(), exclusions: [], proxyHosts: [{ ...base, wafMode, wafParanoiaLevel: null },
      ...(other ? [{ ...base, id: 2, domainNames: ["other.test"], wafMode: "block" as const, wafParanoiaLevel: other }] : [])] };
    const result = hooks.parse(JSON.parse(renderAppsecConfig(model, { ...settings, paranoiaLevel: level }, rules)) as unknown);
    const of = (list?: z.infer<typeof hook>[]) => (list ?? []).filter((entry) => !entry.filter?.includes("other.test")).flatMap((entry) => entry.apply)
      .flatMap((action) => /^Remove(?:In|Out)BandRuleByID\((\d+)\)$/.exec(action)?.[1] ?? []);
    return [of(result.inband.pre_eval), of(result.outofband.pre_eval)];
  };
  expect(removed(1, "block")).toEqual([["920420", "941310"], []]);
  expect(removed(1, "detect")).toEqual([["920420", "941310"], ["920420", "941310"]]);
  expect(removed(1, "block", 3)).toEqual([["920420", "941101", "941310"], []]);
  expect(removed(2, "block")).toEqual([[], []]);
});
test("redirection and 404 hosts at level 1 get the same relief", () => {
  const model = { ...proxyModel(), exclusions: [] };
  const other = { ...model.proxyHosts[0]!, wafMode: "block" as const };
  const dead = { id: other.id, enabled: true, domainNames: ["dead.test"], wafMode: "block" } as unknown as AppsecModel["deadHosts"][number];
  const result = renderAppsecConfig({ ...model, proxyHosts: [], redirectionHosts: [], deadHosts: [dead] }, model.settings.security, [{ id: "920420", category: "protocol", paranoia: 2 }]);
  expect(result).toContain("RemoveInBandRuleByID(920420)");
});
test("only JSON bodies may exceed the field limit, never the query string or forms, and +json types are inspected as JSON", () => {
  const model = { ...proxyModel(), exclusions: [] }, settings = model.settings.security;
  const parsed = z.object({ pre_eval: z.array(hook) }).parse(JSON.parse(renderAppsecConfig(model, settings)) as unknown);
  const allowed = parsed.pre_eval.filter((entry) => entry.apply.some((action) => action.startsWith("AllowProtocolError")));
  expect(allowed).toEqual([{ filter: 'Lower(req.Header.Get("Content-Type")) matches "^application/(?:[^;[:space:]]+[+])?json" && len(req.URL.RawQuery) < 1000',
    apply: ["AllowProtocolError(ProtocolErrorTooManyArgs)"] }]);
  expect(renderCrsSetup("", settings)).toContain('SecRule REQUEST_HEADERS:Content-Type "@rx ^application/(?:[^;[:space:]]+[+])?json" "id:9000010,phase:1,pass,nolog,t:none,t:lowercase,ctl:requestBodyProcessor=JSON"');
});
test("default hosts retain the original setup and hooks even when the catalogue is installed", () => {
  const model = { ...proxyModel(), exclusions: [] }, settings = model.settings.security;
  expect(renderCrsSetup("base", settings, model)).toBe(renderCrsSetup("base", settings));
  expect(renderAppsecConfig(model, settings, catalogue)).toBe(renderAppsecConfig(model, settings));
});
test("SecLang host conditions follow exact/longest-wildcard precedence including same-host aliases and off/admin shadows", () => {
  const names = ["*.example.test", "*.sub.example.test", "exact.sub.example.test", "off.example.test", "admin.example.test"];
  const matching = (owned: string[], request: string) => secLangHostConditions(owned, names).some((condition) =>
    // eslint-disable-next-line security/detect-non-literal-regexp -- Exercises only the renderer's grammar-validated RE2-compatible output.
    new RegExp(condition.pattern).test(request.toLowerCase()) && !(condition.except && new RegExp(condition.except).test(request.toLowerCase())));
  for (const suffix of ["", ".", ":443", ".:38443", ":service", ":80:extra"]) {
    expect(matching([names[0]!], `DEEP.A.EXAMPLE.TEST${suffix}`)).toBe(true);
    for (const name of ["example.test", "a.sub.example.test", "exact.sub.example.test", "off.example.test", "admin.example.test", "a.example.test.evil"]) {
      expect(matching([names[0]!], name + suffix)).toBe(false);
    }
    expect(matching([names[1]!], `A.SUB.EXAMPLE.TEST${suffix}`)).toBe(true);
    expect(matching([names[1]!], `exact.sub.example.test${suffix}`)).toBe(false);
    expect(matching([names[0]!, names[2]!], `EXACT.SUB.EXAMPLE.TEST${suffix}`)).toBe(true);
  }
});
test("threshold and target controls are host-conditioned, deterministic, strictly validated and absent for disabled/off hosts", () => {
  const model = tunedModel(), settings = proxyModel().settings.security;
  model.proxyHosts[0]!.wafAnomalyThreshold = 10;
  model.proxyHosts[0]!.domainNames = ["*.example.test"];
  model.proxyHosts[1]!.domainNames = ["b.example.test"];
  model.exclusions = [
    { kind: "target", ruleId: "941100", target: "ARGS:comment", note: "", id: 1, proxyHostId: 1, createdAt: "2026-11-20T00:00:00Z" },
    { kind: "target", ruleId: null, target: "REQUEST_HEADERS:X-Example", note: "", id: 2, proxyHostId: 1, createdAt: "2026-11-20T00:00:00Z" },
  ];
  const output = renderCrsSetup("", settings, model);
  expect(output).toContain('id:9000100,phase:1,pass,nolog,t:none,t:lowercase,chain"');
  expect(output).toContain('!@rx ^(?:b[.]example[.]test)[.]?(?::.*)?$');
  expect(output).toContain("setvar:tx.inbound_anomaly_score_threshold=10,ctl:ruleRemoveTargetById=941100;ARGS:comment,ctl:ruleRemoveTargetByTag=OWASP_CRS;REQUEST_HEADERS:X-Example");
  expect(renderCrsSetup("", settings, { ...model, proxyHosts: [...model.proxyHosts].reverse() })).toBe(output);
  expect(renderAppsecConfig(model, settings, catalogue)).not.toContain("ARGS:comment");
  for (const disabled of [true, false]) {
    model.proxyHosts[0]!.enabled = !disabled; model.proxyHosts[0]!.wafMode = disabled ? "block" : "off";
    expect(renderCrsSetup("", settings, model)).not.toContain("ctl:ruleRemove");
  }
});
test("generated-input properties: only validated literals reach SecLang; no input quote, comma, escape or newline survives", () => {
  const settings = proxyModel().settings.security;
  for (let i = 0; i < 512; i++) {
    const model = tunedModel(), name = `a${i.toString(36)}-b.example.test`, target = `ARGS:comment_${i}.value`;
    expect(WafTarget.safeParse(target).success).toBe(true);
    model.proxyHosts[0]!.domainNames = [name]; model.proxyHosts[0]!.wafAnomalyThreshold = 3 + i % 98;
    const conditions = secLangHostConditions([name], [name]);
    expect(conditions[0]!.pattern).not.toMatch(/["'\\,\n\r]/);
    const output = renderCrsSetup("", settings, model);
    expect(output.split("\n").filter((line) => line.startsWith("SecRule REQUEST_HEADERS:Host"))).toHaveLength(1);
    const char = String.fromCharCode(i % 128);
    for (const hostile of ['"', "'", "\\n", "\\", ",", "\n", "\r", ";", char]) {
      const domain = `a${hostile}.example.test`;
      if (!DomainName.safeParse(domain).success) expect(() => secLangHostConditions([domain], [domain])).toThrow();
      const input = { kind: "target", ruleId: "941100", target: `ARGS:c${hostile}`, note: "" };
      if (!WafTarget.safeParse(input.target).success) expect(WafExclusionInputSchema.safeParse(input).success).toBe(false);
    }
  }
});
