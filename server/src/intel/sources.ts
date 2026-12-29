/* eslint-disable security/detect-unsafe-regex -- Fixed tag grammars only run on Zod-bounded (200-character) GitHub tags. */
import type { IntelSourceKind } from "@npc/shared";
import { canonicalComponent } from "./matching";
import { alpineArchitecture, alpineBranch, alpinePackage, ipsAlpinePackage } from "./alpine";
import type { AlpineArchitecture } from "./alpine";
import type { Shipped } from "./inventory";
export interface Source { name: string; kind: IntelSourceKind; url: string; component: string; repo?: string; tag?: RegExp; cpe?: string; refs?: boolean; architecture?: AlpineArchitecture }
const semver = /^v?(\d+\.\d+(?:\.\d+){0,2}(?:-?(?:rc|beta|alpha)\d+|-[0-9A-Za-z.-]+)?)$/;
const github = (component: string, repo: string, tags = false, tag = semver): Source => ({ name: `github.${component}`, component, repo, tag,
  kind: tags ? "github_tags" : "github_releases", url: `https://api.github.com/repos/${repo}/${tags ? "tags?per_page=100" : "releases?per_page=10"}` });
export const githubSources: readonly Source[] = [
  github("nginx", "nginx/nginx", true, /^release-(\d+\.\d+\.\d+)$/),
  github("openssl", "openssl/openssl", false, /^openssl-(\d+\.\d+\.\d+)$/),
  github("pcre2", "PCRE2Project/pcre2", false, /^pcre2-(\d+\.\d+)$/), github("zlib", "madler/zlib", true),
  github("luajit", "openresty/luajit2", true, /^v(\d+\.\d+-\d{8})$/),
  github("lua-nginx", "openresty/lua-nginx-module", true), github("resty-core", "openresty/lua-resty-core", true),
  github("resty-lrucache", "openresty/lua-resty-lrucache", true), github("ndk", "vision5/ngx_devel_kit", true),
  github("ngx-brotli", "google/ngx_brotli", true, /^v(\d+\.\d+\.\d+(?:rc\d*)?)$/), github("brotli", "google/brotli"), github("ngx-zstd", "tokers/zstd-nginx-module", true),
  github("headers-more", "openresty/headers-more-nginx-module", true), github("geoip2", "leev/ngx_http_geoip2_module", true),
  github("maxminddb", "maxmind/libmaxminddb"), github("zstd", "meta/zstd"),
  github("lua-cjson", "openresty/lua-cjson", true), github("resty-http", "ledgetech/lua-resty-http", true), github("resty-string", "openresty/lua-resty-string", true),
  github("crowdsec", "crowdsecurity/crowdsec"), github("bouncer", "crowdsecurity/cs-nginx-bouncer"),
  github("lego", "go-acme/lego"), github("tini", "krallin/tini"), github("bun", "oven-sh/bun", true, /^bun-v(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/),
  github("coreruleset", "coreruleset/coreruleset"),
  { ...github("go", "golang/go", true, /^go(\d+(?:\.\d+){0,2}(?:rc\d+|beta\d+)?)$/), refs: true, url: "https://api.github.com/repos/golang/go/git/matching-refs/tags/go" },
];
export const urls = {
  nginx: "https://nginx.org/en/security_advisories.html", openssl: "https://openssl-library.org/news/secjson/",
  osv: "https://api.osv.dev/v1/querybatch", osvDetail: "https://api.osv.dev/v1/vulns/",
  nvd: "https://services.nvd.nist.gov/rest/json/cves/2.0", hub: "https://raw.githubusercontent.com/crowdsecurity/hub/master/.index.json",
  cloudflare4: "https://www.cloudflare.com/ips-v4", cloudflare6: "https://www.cloudflare.com/ips-v6",
} as const;
export const dbipUrl = (at: Date) => `https://download.db-ip.com/free/dbip-country-lite-${at.toISOString().slice(0, 7)}.mmdb.gz`;
export const nvdSources: readonly Source[] = [["nginx", "f5:nginx_open_source"], ["openssl", "openssl:openssl"], ["pcre2", "pcre:pcre2"], ["zlib", "zlib:zlib"], ["luajit", "luajit:luajit"]].map(([component = "", cpe = ""]) =>
  ({ name: `nvd.${component}`, component, kind: "nvd", url: urls.nvd, cpe: `cpe:2.3:a:${cpe}` }));
export function sources(now: Date, manifest: string | null, shipped: Shipped[] = []): Source[] {
  const architectures = new Set(shipped.filter((item) => alpinePackage(item.component)).map((item) => alpineArchitecture(item.component)));
  const alpine: Source[] = [...architectures].sort().map((architecture) => ({ name: `alpine.main.${architecture}`, kind: "alpine_apkindex",
    component: "*", architecture, url: `https://dl-cdn.alpinelinux.org/alpine/v${alpineBranch()}/main/${architecture}/APKINDEX.tar.gz` }));
  return [...githubSources, ...nvdSources, ...alpine,
    { name: "nginx.advisories", component: "nginx", kind: "nginx_advisories", url: urls.nginx },
    { name: "openssl.secjson", component: "openssl", kind: "openssl_secjson", url: urls.openssl },
    { name: "osv", component: "*", kind: "osv", url: urls.osv },
    { name: "crowdsec.hub", component: "crowdsec-hub", kind: "crowdsec_hub", url: urls.hub },
    { name: "dbip", component: "geoip", kind: "dbip", url: dbipUrl(now) },
    { name: "cloudflare.v4", component: "cloudflare", kind: "cloudflare", url: urls.cloudflare4 },
    { name: "cloudflare.v6", component: "cloudflare", kind: "cloudflare", url: urls.cloudflare6 },
    ...(manifest ? [{ name: "manifest", component: "npc", kind: "manifest" as const, url: manifest }] : [])];
}
export const sourceComponent = (component: string) => canonicalComponent(component.replace(/^(musl|libgcc|libstdcxx|ca-certificates|tzdata)-arm64$/, "$1"));
export function forComponent(component: string, all: Source[]): Source[] {
  const name = sourceComponent(component);
  return all.filter((source) => source.component === name || (source.kind === "alpine_apkindex" && alpinePackage(component) && source.architecture === alpineArchitecture(component)) ||
    (source.kind === "osv" && (component.startsWith("npm.") || alpinePackage(component) || ipsAlpinePackage(component) || ["crowdsec", "lego", "bouncer", "go"].includes(name))) ||
    (source.kind === "crowdsec_hub" && component.startsWith("hub.")));
}
