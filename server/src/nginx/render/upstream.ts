import { ForwardHost, IdSchema, IpAddress } from "@npc/shared";
import type { UpstreamResolution } from "../model";

export function upstreamAddress(address: string, facts: UpstreamResolution, kind: "proxy" | "location" | "stream" | "auth", ownerId: number, locationId?: number): { address: string; setup: string } {
  const valid = ForwardHost.parse(address);
  if (IpAddress.safeParse(valid).success || facts.hosts?.includes(valid)) {
    return { address: valid.includes(":") ? `[${valid}]` : valid, setup: "" };
  }
  const variable = `$npc_upstream_${kind}_${IdSchema.parse(ownerId)}${locationId === undefined ? "" : `_${IdSchema.parse(locationId)}`}`;
  return { address: variable, setup: `set ${variable} "${valid}";\n` };
}

export function resolver(facts: UpstreamResolution): string {
  const addresses = facts.nameservers?.length ? facts.nameservers : ["127.0.0.11"];
  return `resolver ${addresses.map((address) => {
    const valid = IpAddress.parse(address);
    return valid.includes(":") ? `[${valid}]` : valid;
  }).join(" ")} valid=30s;\nresolver_timeout 5s;\n`;
}
