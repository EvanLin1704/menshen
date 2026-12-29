import { expect, test } from "bun:test";
import { InventoryItemSchema, InventorySchema } from "@npc/shared";
import type { HubItem } from "@npc/shared";
import { securityFixture } from "../security/testing";
import { createInventory, goPackages, loadImage, loadNpm, packageComponent } from "./inventory";
import { readSecuritySettings } from "../settings/service";
import { intelFixture } from "./testing";
import { forComponent, sources } from "./sources";
import imageInventory from "../../../image/inventory.json";
import { extract } from "./extractors/apkindex";
import { fixture } from "./testing";

test("inventory assembles actual image rows, fake cscli installed versions, npm inventory, Bun and security facts", async () => {
  const f = await securityFixture();
  try {
    f.files.writeText(f.config.inventoryPath, JSON.stringify(imageInventory));
    const npmPath = f.config.inventoryPath.replace("inventory.json", "npm-inventory.json");
    f.files.writeText(npmPath, JSON.stringify([{ name: "@test/pkg", version: "1.0.0", purl: "pkg:npm/%40test/pkg@1.0.0", licence: "MIT" }]));
    const inventory = InventorySchema.parse(await f.areas.intel.inventory());
    for (const item of imageInventory) expect(inventory.items.find((row) => row.component === item.component)?.version).toBe(item.version);
    expect(inventory.items.find((row) => row.component === "bun-runtime")).toMatchObject({ version: Bun.version, kind: "runtime", sources: ["github_tags"] });
    expect(inventory.items.some((row) => row.component === "npc" && row.kind === "runtime")).toBe(true);
    expect(inventory.items.some((row) => row.component === "geoip" && row.kind === "data")).toBe(true);
    expect(inventory.items.some((row) => row.component === "cloudflare" && row.kind === "data")).toBe(true);
    expect(inventory.items.some((row) => row.component === packageComponent("npm", "@test/pkg", "1.0.0") && row.sources.includes("osv"))).toBe(true);
    expect(inventory.items.filter((row) => row.kind === "hub").length).toBeGreaterThan(0);
    expect(f.commands.some((args) => args[0] === "hub" && args[1] === "list")).toBe(true);
    const all = sources(f.now(), null, loadImage(f.config.inventoryPath, f.files));
    for (const item of imageInventory) expect(forComponent(item.component, all).length).toBeGreaterThan(0);
    const packages = goPackages(loadImage(f.config.inventoryPath, f.files));
    expect(packages.filter((row) => row.component === "crowdsec").length).toBe(process.arch === "arm64" ? 235 : 230);
    expect(packages.some((row) => row.component === "lego-amd64" && row.purl === "pkg:golang/github.com/go-acme/lego/v5")).toBe(true);
    expect(packages.some((row) => row.name === "stdlib" && row.version === "1.27.5")).toBe(true);
  } finally { f.cleanup(); }
});
test("CrowdSec intel uses linked modules and required versions for replaced dependencies", () => {
  for (const architecture of ["x64", "arm64"]) {
    const packages = goPackages([{ component: "crowdsec", version: "v1.8.3", kind: "image" }], architecture);
    expect(packages).toHaveLength(architecture === "arm64" ? 235 : 230);
    expect(packages.some((row) => row.name === "modernc.org/sqlite")).toBe(architecture === "arm64");
    expect(packages.some((row) => row.name === "github.com/mattn/go-sqlite3")).toBe(architecture === "x64");
    for (const [name, version] of [
      ["github.com/corazawaf/coraza/v3", "v3.8.1"],
      ["golang.org/x/net", "v0.64.0"],
      ["golang.org/x/crypto", "v0.60.0"],
      ["github.com/jackc/pgx/v5", "v5.13.0"],
      ["go.opentelemetry.io/otel", "v1.45.0"],
      ["go.opentelemetry.io/otel/metric", "v1.45.0"],
      ["go.opentelemetry.io/otel/trace", "v1.45.0"],
      ["github.com/klauspost/compress", "v1.20.2"],
      ["github.com/go-logr/logr", "v1.4.4"],
    ]) expect(packages.find((row) => row.name === name)?.version).toBe(version);
    for (const name of ["github.com/crowdsecurity/coraza/v3", "github.com/go-jose/go-jose/v4",
      "github.com/yuin/goldmark", "go.etcd.io/etcd/server/v3", "github.com/google/cel-go", "rsc.io/pdf",
      "github.com/jackc/pgproto3", "github.com/jackc/pgproto3/v2", "github.com/jackc/pgx/v4"]) expect(packages.some((row) => row.name === name)).toBe(false);
  }
  expect(goPackages([{ component: "crowdsec", version: "v1.8.2", kind: "image" }])).toHaveLength(1);
});
test("missing image/npm files are empty; malformed, oversized, duplicate and mismatched purls fail closed", () => {
  const f = intelFixture();
  try {
    expect(loadImage(f.config.inventoryPath, f.files)).toEqual([]); expect(loadNpm(f.config.inventoryPath, f.files)).toEqual([]);
    f.files.writeText(f.config.inventoryPath, "bad"); expect(() => loadImage(f.config.inventoryPath, f.files)).toThrow();
    f.files.writeText(f.config.inventoryPath, JSON.stringify([{ component: "nginx", version: "1.30.6" }, { component: "nginx", version: "1.30.6" }]));
    expect(() => loadImage(f.config.inventoryPath, f.files)).toThrow();
    f.files.writeText(f.config.inventoryPath, JSON.stringify([{ name: "hono", version: "1.0.0", licence: "MIT", purl: "pkg:npm/other" }]));
    expect(() => loadNpm(f.config.inventoryPath, f.files)).toThrow();
    f.files.writeText(f.config.inventoryPath, JSON.stringify(["1.14.1", "2.8.1"].map((version) => ({ name: "tslib", version, purl: `pkg:npm/tslib@${version}`, licence: "0BSD" }))));
    expect(new Set(loadNpm(f.config.inventoryPath, f.files).map((item) => item.component)).size).toBe(2);
    f.files.writeText(f.config.inventoryPath, " ".repeat(2 * 1024 * 1024 + 1)); expect(() => loadImage(f.config.inventoryPath, f.files)).toThrow();
  } finally { f.cleanup(); }
});
test("inventory recomputes existing mainline/prerelease rows and shows only the eligible stable latest release", async () => {
  const f = intelFixture();
  try {
    f.files.writeText(f.config.inventoryPath, '[{"component":"nginx","version":"1.30.6"}]');
    for (const version of ["1.31.8", "1.30.7", "1.30.6", "1.32.0-rc1"]) f.store.upsertRelease({ component: "nginx", version, publishedAt: null, url: null }, "1.29.0-rc1");
    const inventory = createInventory({ ...f, inventoryPath: f.config.inventoryPath,
      security: { hub: { status: () => Promise.resolve({ items: [], ...readSecuritySettings(f.db).hub }) } } });
    expect((await inventory.read([])).items.find((item) => item.component === "nginx")).toMatchObject({ label: "nginx", latestVersion: "1.30.7", newer: true });
    expect(f.store.allReleases().filter((item) => item.isNewer).map((item) => item.version)).toEqual(["1.30.7"]);
    f.db.execute("DELETE FROM releases WHERE version='1.30.7'");
    expect((await inventory.read([])).items.find((item) => item.component === "nginx")).toMatchObject({ latestVersion: "1.30.6", newer: false });
  } finally { f.cleanup(); }
});

test("inventory preserves npm/hub names and uses matching facts for equal tags, newer releases and the OpenSSL series", async () => {
  const f = intelFixture();
  try {
    const image = [{ component: "pcre2", version: "pcre2-10.49" }, { component: "zlib", version: "v1.3.2" },
      { component: "luajit", version: "v2.1-20261023" }, { component: "openssl", version: "3.5.9" }];
    f.files.writeText(f.config.inventoryPath, JSON.stringify(image));
    f.files.writeText(f.config.inventoryPath.replace("inventory.json", "npm-inventory.json"), JSON.stringify([
      { name: "@hexagon/base64", version: "1.0.0", purl: "pkg:npm/%40hexagon/base64@1.0.0", licence: "MIT" },
    ]));
    for (const [component, version] of [["pcre2", "10.49"], ["zlib", "1.3.2"], ["luajit", "2.1-20261023"],
      ["openssl", "3.5.9"], ["openssl", "3.5.10"], ["openssl", "3.6.1"], ["openssl", "4.1.0"]]) {
      f.store.upsertRelease({ component: component!, version: version!, publishedAt: null, url: null }, "0.0.0");
    }
    const hubItems: HubItem[] = [
      { type: "appsec-rules", name: "crowdsecurity/experimental-no-user-agent", localVersion: "1.0", hubVersion: "1.1", status: "upgradable" },
      { type: "collections", name: "crowdsecurity/nginx", localVersion: "1.0", hubVersion: "1.0", status: "installed" },
      { type: "parsers", name: "crowdsecurity/old", localVersion: "2.0", hubVersion: "1.0", status: "installed" },
    ];
    const inventory = createInventory({ ...f, inventoryPath: f.config.inventoryPath, npmFiles: f.files,
      security: { hub: { status: () => Promise.resolve({ items: hubItems, ...readSecuritySettings(f.db).hub }) } } });
    const items = (await inventory.read([])).items;
    expect(items.find((item) => item.component === packageComponent("npm", "@hexagon/base64", "1.0.0"))).toMatchObject({
      label: "@hexagon/base64", latestVersion: null, newer: false,
    });
    for (const hub of hubItems) expect(items.find((item) => item.component === packageComponent("hub", `${hub.type}/${hub.name}`))).toMatchObject({
      label: `${hub.type}/${hub.name}`, latestVersion: hub.hubVersion, newer: hub.status === "upgradable",
    });
    for (const [component, latestVersion] of [["pcre2", "10.49"], ["zlib", "1.3.2"], ["luajit", "2.1-20261023"]]) {
      expect(items.find((item) => item.component === component)).toMatchObject({ label: component, latestVersion, newer: false });
    }
    expect(items.find((item) => item.component === "openssl")).toMatchObject({ latestVersion: "3.5.10", newer: true });
    expect(f.store.allReleases().filter((item) => item.isNewer).map((item) => item.version)).toEqual(["3.5.10"]);
    f.db.execute("DELETE FROM releases WHERE version = '3.5.10'");
    expect((await inventory.read([])).items.find((item) => item.component === "openssl")).toMatchObject({ latestVersion: "3.5.9", newer: false });
  } finally { f.cleanup(); }
});

test("inventory display labels are bounded printable text and newer is a required boolean", () => {
  const label = InventoryItemSchema.shape.label, newer = InventoryItemSchema.shape.newer;
  for (const value of ["@hexagon/base64", "appsec-rules/crowdsecurity/example", "安全性 <script>text</script>", "x".repeat(200)]) {
    expect(label.safeParse(value).success).toBe(true);
  }
  for (const value of [undefined, "", "x".repeat(201), "a\n", "a\r", "a\t", "a\0", "a\x7f", "a\u0085", "a\u202e", "\ud800"]) {
    expect(label.safeParse(value).success).toBe(false);
  }
  for (const value of [true, false]) expect(newer.safeParse(value).success).toBe(true);
  for (const value of [undefined, null, "false", 0]) expect(newer.safeParse(value).success).toBe(false);
});

test("Alpine inventory reports the same-branch package revision and clears newer after installing it", async () => {
  const f = intelFixture();
  try {
    const image = [{ component: "libgcc", version: "15.2.0-r5" }, { component: "libstdcxx", version: "15.2.0-r5" },
      { component: "tzdata", version: "2026e-r0" }];
    f.files.writeText(f.config.inventoryPath, JSON.stringify(image));
    const inventory = createInventory({ ...f, inventoryPath: f.config.inventoryPath,
      security: { hub: { status: () => Promise.resolve({ items: [], ...readSecuritySettings(f.db).hub }) } } });
    const all = sources(f.now(), null, inventory.base()), source = all.find((item) => item.name === "alpine.main.x86_64")!;
    for (const release of extract(await fixture("alpine-main-x86_64.synthetic.tar.gz"), source).releases ?? []) {
      f.store.upsertRelease(release, image.find((item) => item.component === release.component)?.version ?? release.version);
    }
    const rows = (await inventory.read(all)).items;
    for (const component of ["libgcc", "libstdcxx"]) expect(rows.find((item) => item.component === component)).toMatchObject({
      version: "15.2.0-r5", latestVersion: "15.2.0-r6", newer: true, sources: ["alpine_apkindex", "osv"],
    });
    expect(rows.find((item) => item.component === "tzdata")).toMatchObject({ latestVersion: "2026e-r0", newer: false });
    expect(f.store.allReleases().some((item) => item.version.startsWith("16.") || item.version.startsWith("2026f"))).toBe(false);
    f.files.writeText(f.config.inventoryPath, JSON.stringify(image.map((item) => ({ ...item, version: item.version.replace("-r5", "-r6") }))));
    expect((await inventory.read(all)).items.filter((item) => ["libgcc", "libstdcxx"].includes(item.component)).every((item) => !item.newer)).toBe(true);
    expect(inventory.packages().filter((item) => item.ecosystem === "Alpine:v3.24")).toHaveLength(3);
  } finally { f.cleanup(); }
});
