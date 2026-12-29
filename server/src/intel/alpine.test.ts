import { expect, test } from "bun:test";
import { alpineBranch, alpinePackagesFor, ipsAlpinePackage, ipsAlpinePackages } from "./alpine";
import { forComponent, githubSources, sources } from "./sources";
import type { Shipped } from "./inventory";
import imageInventory from "../../../image/inventory.json";

test("Alpine source URLs derive from the build pin and only architectures present in inventory are requested", () => {
  const shipped: Shipped[] = imageInventory.map((item) => ({ ...item, kind: "image" }));
  const all = sources(new Date("2026-11-02"), null, shipped);
  expect(alpineBranch()).toBe("3.24");
  expect(all.filter((item) => item.kind === "alpine_apkindex").map((item) => [item.name, item.url])).toEqual([
    ["alpine.main.aarch64", "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/aarch64/APKINDEX.tar.gz"],
    ["alpine.main.x86_64", "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/APKINDEX.tar.gz"],
  ]);
  const names = ["musl", "libgcc", "libstdcxx", "ca-certificates", "tzdata"];
  for (const component of names) {
    expect(forComponent(component, all).map((item) => item.name)).toEqual(["alpine.main.x86_64", "osv"]);
    expect(forComponent(component + "-arm64", all).map((item) => item.name)).toEqual(["alpine.main.aarch64", "osv"]);
  }
  expect(githubSources.some((source) => names.includes(source.component))).toBe(false);
  expect(githubSources).toHaveLength(26);
  expect(sources(new Date(), null).some((source) => source.kind === "alpine_apkindex")).toBe(false);
  for (const component of ["musl", "musl-arm64"]) {
    expect(sources(new Date(), null, [{ component, version: "1.2.6-r3", kind: "image" }]).filter((source) => source.kind === "alpine_apkindex")).toHaveLength(1);
  }
  expect(alpineBranch("ALPINE_IMAGE='alpine:3.25.1@sha256:" + "a".repeat(64) + "'")).toBe("3.25");
  for (const invalid of ["", "ALPINE_IMAGE='alpine:edge'", "ALPINE_IMAGE='https://evil.test/3.24.3'", "ALPINE_IMAGE='alpine:3.24.3/../../edge'"]) {
    expect(() => alpineBranch(invalid)).toThrow();
  }
  const packages = alpinePackagesFor(shipped);
  const base = packages.filter((item) => !ipsAlpinePackage(item.component));
  expect(base).toHaveLength(10);
  expect(base.map((item) => item.name)).toEqual(["musl", "gcc", "gcc", "ca-certificates", "tzdata", "musl", "gcc", "gcc", "ca-certificates", "tzdata"]);
  expect(packages).toHaveLength(10 + ipsAlpinePackages.length);
  const ipsNames = packages.filter((item) => ipsAlpinePackage(item.component)).map((item) => item.name);
  for (const origin of ["suricata", "elfutils", "file", "lz4", "zstd"]) expect(ipsNames).toContain(origin);
  expect(forComponent("suricata", all).map((item) => item.name)).toEqual(["osv"]);
  expect(packages.every((item) => item.ecosystem === "Alpine:v3.24")).toBe(true);
  for (const item of packages) expect(item.version).toBe(shipped.find((row) => row.component === item.component)?.version ?? "");
});
