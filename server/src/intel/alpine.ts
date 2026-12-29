import pins from "../../../image/versions.env" with { type: "text" };
import type { Package, Shipped } from "./inventory";

export const alpinePackages = [
  { component: "musl", binary: "musl", origin: "musl" },
  { component: "libgcc", binary: "libgcc", origin: "gcc" },
  { component: "libstdcxx", binary: "libstdc++", origin: "gcc" },
  { component: "ca-certificates", binary: "ca-certificates-bundle", origin: "ca-certificates" },
  { component: "tzdata", binary: "tzdata", origin: "tzdata" },
] as const;
export type AlpineArchitecture = "x86_64" | "aarch64";
export function alpinePackage(component: string) {
  return alpinePackages.find((item) => item.component === component.replace(/-arm64$/, ""));
}
export const ipsAlpinePackages = [
  { component: "suricata", binary: "suricata", origin: "suricata" },
  { component: "suri-hiredis", binary: "hiredis", origin: "hiredis" },
  { component: "suri-jansson", binary: "jansson", origin: "jansson" },
  { component: "suri-libbpf", binary: "libbpf", origin: "libbpf" },
  { component: "suri-libcap-ng", binary: "libcap-ng", origin: "libcap-ng" },
  { component: "suri-libelf", binary: "libelf", origin: "elfutils" },
  { component: "suri-libmagic", binary: "libmagic", origin: "file" },
  { component: "suri-libmaxminddb-libs", binary: "libmaxminddb-libs", origin: "libmaxminddb" },
  { component: "suri-libmnl", binary: "libmnl", origin: "libmnl" },
  { component: "suri-libnet", binary: "libnet", origin: "libnet" },
  { component: "suri-libnetfilter-log", binary: "libnetfilter_log", origin: "libnetfilter_log" },
  { component: "suri-libnetfilter-queue", binary: "libnetfilter_queue", origin: "libnetfilter_queue" },
  { component: "suri-libnfnetlink", binary: "libnfnetlink", origin: "libnfnetlink" },
  { component: "suri-libpcap", binary: "libpcap", origin: "libpcap" },
  { component: "suri-lz4-libs", binary: "lz4-libs", origin: "lz4" },
  { component: "suri-pcre2", binary: "pcre2", origin: "pcre2" },
  { component: "suri-vectorscan", binary: "vectorscan", origin: "vectorscan" },
  { component: "suri-yaml", binary: "yaml", origin: "yaml" },
  { component: "suri-zlib", binary: "zlib", origin: "zlib" },
  { component: "suri-zstd-libs", binary: "zstd-libs", origin: "zstd" },
] as const;
export function ipsAlpinePackage(component: string) {
  return ipsAlpinePackages.find((item) => item.component === component);
}
export const alpineArchitecture = (component: string): AlpineArchitecture => component.endsWith("-arm64") ? "aarch64" : "x86_64";
export function alpineBranch(versions = pins): string {
  const match = /^ALPINE_IMAGE='alpine:([1-9]\d*)\.(\d+)\.\d+@sha256:[a-f0-9]{64}'$/m.exec(versions);
  if (!match) throw new Error("Invalid pinned Alpine image");
  return `${match[1]}.${match[2]}`;
}
export type AlpineEcosystem = `Alpine:v${string}`;
export function alpinePackagesFor(shipped: Shipped[]): Package[] {
  const branch = alpineBranch();
  return shipped.flatMap((item) => {
    const pkg = alpinePackage(item.component) ?? ipsAlpinePackage(item.component);
    if (!pkg) return [];
    return [{ component: item.component, name: pkg.origin, version: item.version,
      purl: `pkg:apk/alpine/${pkg.origin}?arch=${alpineArchitecture(item.component)}&distro=alpine-${branch}`,
      ecosystem: `Alpine:v${branch}` }];
  });
}
