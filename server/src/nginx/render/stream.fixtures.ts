import { emptyModel, resource } from "../fixtures";
import type { HostModel } from "../model";
import type { RenderModel } from ".";

export function streamModels(): Map<string, HostModel> {
  const cases: [string, boolean, boolean, string[]][] = [
    ["bans-only", true, true, []],
    ["allowlist-only", true, false, ["203.0.113.0/24", "2001:db8::/32", "192.0.2.1"]],
    ["both", true, true, ["203.0.113.0/24", "2001:db8::/32"]],
    ["neither", true, false, []],
    ["crowdsec-disabled", false, true, ["203.0.113.0/24"]],
  ];
  return new Map(cases.map(([name, enabled, crowdsecBans, allowedSources]) => [name, {
    ...emptyModel(), crowdsec: { enabled, apiKey: enabled ? "test-bouncer-key-0123456789" : null },
    streams: [{ ...resource, incomingPort: 19022, forwardingHost: "127.0.0.1", forwardingPort: 22,
      tcpForwarding: true, udpForwarding: true, enabled: true, crowdsecBans, allowedSources, geoMode: "off", geoCountries: [], healthCheck: false }],
  }]));
}

export function streamCountryModels(): Map<string, RenderModel> {
  const models = new Map<string, RenderModel>();
  for (const geoMode of ["allow", "deny", "off"] as const) {
    for (const hostname of [false, true]) {
      const model: RenderModel = structuredClone(streamModels().get("both")!);
      model.geoipAvailable = true; model.settings.security.geoip.enabled = true;
      Object.assign(model.streams[0]!, { geoMode, geoCountries: ["TW", "US"], forwardingHost: hostname ? "stream-upstream.invalid" : "192.0.2.10" });
      models.set(`${geoMode}-${hostname ? "hostname" : "ip"}`, model);
    }
  }
  const missing = structuredClone(models.get("allow-ip")!); missing.geoipAvailable = false;
  models.set("unavailable", missing);
  const disabled = structuredClone(models.get("deny-hostname")!); disabled.settings.security.geoip.enabled = false;
  models.set("disabled", disabled);
  return models;
}
