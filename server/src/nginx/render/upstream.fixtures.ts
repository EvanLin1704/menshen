import { proxyModel, resource } from "../fixtures";
import type { RenderModel } from ".";

export function upstreamModel(address = "does-not-exist.invalid"): RenderModel {
  const model: RenderModel = proxyModel();
  model.nameservers = ["10.0.0.53", "2001:db8::53"];
  model.hosts = ["localhost", "host.docker.internal"];
  const host = model.proxyHosts[0]!;
  Object.assign(host, { id: 7, certificateId: 3, forwardScheme: "https", forwardHost: address, forwardPort: 9443, cachingEnabled: true,
    forwardAuthUrl: `https://${address.includes(":") ? `[${address}]` : address}:8444/verify?next=a%2Fb&x=1` });
  host.locations = [{ id: 9, proxyHostId: 7, position: 0, path: "/api/", forwardScheme: "https", forwardHost: address,
    forwardPort: 9444, advancedConfig: "" }];
  model.streams = [{ ...resource, id: 7, incomingPort: 19001, forwardingHost: address, forwardingPort: 19002,
    tcpForwarding: true, udpForwarding: true, enabled: true, allowedSources: [], crowdsecBans: true, geoMode: "off", geoCountries: [], healthCheck: false }];
  return model;
}

export function upstreamModels(): Map<string, RenderModel> {
  return new Map([
    ["ipv4", upstreamModel("192.0.2.10")],
    ["ipv6", upstreamModel("2001:db8::10")],
    ["hosts", upstreamModel("host.docker.internal")],
    ["dns", upstreamModel()],
    ["no-nameservers", { ...upstreamModel(), nameservers: [] }],
  ]);
}
