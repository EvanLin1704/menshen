import { expect, test } from "bun:test";
import type { Principal } from "../auth";
import { proxyInput, wiredFixture } from "./testing";

test("a host is found by exact name, then longest wildcard, enabled hosts first", async () => {
  const f = await wiredFixture(), reader: Principal = { kind: "api_token", role: "admin", tokenScopes: ["read"], userId: 1, label: "reader" };
  try {
    const admin = await f.admin(), find = (name: string) => { const host = f.areas.hosts.find(name, reader); return host && `${host.kind}:${host.id}:${host.enabled}`; };
    const dead = { domainNames: ["*.a.corp.example"], certificateId: null, sslForced: false, http3: false, hstsEnabled: false, hstsSubdomains: false, advancedConfig: "", enabled: true };
    for (const input of [{ domainNames: ["*.corp.example"] }, { domainNames: ["shop.corp.example", "*.shop.corp.example"] }, { domainNames: ["off.corp.example"], enabled: false }, { domainNames: ["off.test"], enabled: false }]) {
      expect((await admin.request("/proxy-hosts", "POST", { ...proxyInput, ...input })).status).toBe(201);
    }
    expect((await admin.request("/dead-hosts", "POST", dead)).status).toBe(201);
    expect(["shop.corp.example", "x.shop.corp.example", "x.corp.example", "x.a.corp.example", "off.corp.example", "off.test", "none.test"].map(find)).toEqual(["proxy:2:true", "proxy:2:true", "proxy:1:true", "dead:1:true", "proxy:1:true", "proxy:4:false", null]);
    expect(() => find("not a name")).toThrow(); expect(() => f.areas.hosts.find("shop.corp.example", { ...reader, tokenScopes: ["mcp"] })).toThrow();
  } finally { f.cleanup(); }
});
