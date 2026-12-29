import { expect, test } from "bun:test";
import { intelFixture } from "./testing";
import type { AdvisoryFinding } from "./extractors/common";
import type { Package } from "./inventory";
import { packageComponent } from "./inventory";
const finding: AdvisoryFinding = { id: "GO-2026-1234", component: "crowdsec", package: "pkg:golang/example.com/a", source: "osv", severity: "high", cvss: 7.5,
  summary: "A dependency advisory", url: "https://osv.dev/vulnerability/GO-2026-1234", publishedAt: null,
  ranges: [{ introduced: "1.0.0", fixed: "1.1.0" }], affected: ">=1.0.0 <1.1.0" };
test("OSV matches retain dependency versions across restart and recompute every affected dependency after upgrades", () => {
  const f = intelFixture();
  try {
    const second = { ...finding, package: "pkg:golang/example.com/b" };
    f.store.upsertAdvisory(finding, "1.0.5", [{ finding, version: "1.0.5" }, { finding: second, version: "1.0.9" }]);
    const packages: Package[] = ["a", "b"].map((name) => ({ component: "crowdsec", name: `example.com/${name}`, purl: `pkg:golang/example.com/${name}`, version: "1.1.0", ecosystem: "Go" }));
    f.store.refreshAdvisories(new Map([["crowdsec", "1.8.2"]])); expect(f.store.advisory(finding.id)?.status).toBe("open");
    packages[1]!.version = "1.0.9"; f.store.refreshAdvisories(new Map([["crowdsec", "1.8.2"]]), packages); expect(f.store.advisory(finding.id)?.status).toBe("open");
    packages[1]!.version = "1.1.0"; f.store.refreshAdvisories(new Map([["crowdsec", "1.8.2"]]), packages); expect(f.store.advisory(finding.id)?.status).toBe("fixed_in_image");
    f.store.updateAdvisory(finding.id, { status: "ignored", note: "Operator note", ignoredUntil: "2026-10-30T12:00:01Z" });
    f.store.upsertAdvisory(finding, "1.0.5"); expect(f.store.advisory(finding.id)).toMatchObject({ status: "ignored", note: "Operator note" });
    f.advance(1000); f.store.refreshAdvisories(new Map()); expect(f.store.advisory(finding.id)?.status).toBe("open");
  } finally { f.cleanup(); }
});
test("OSV advisories for packages the image no longer ships become not_affected; ignored stays ignored", () => {
  const f = intelFixture();
  try {
    const other = { ...finding, id: "GO-2026-5678", package: "pkg:golang/example.com/c" };
    f.store.upsertAdvisory(finding, "1.0.5", [{ finding, version: "1.0.5" }]);
    f.store.upsertAdvisory(other, "1.0.5", [{ finding: other, version: "1.0.5" }]);
    f.store.updateAdvisory(other.id, { status: "ignored", note: "kept", ignoredUntil: null });
    const shipped: Package[] = [{ component: "crowdsec", name: "example.com/b", purl: "pkg:golang/example.com/b", version: "1.0.0", ecosystem: "Go" }];
    f.store.refreshAdvisories(new Map([["crowdsec", "1.8.2"]]), shipped);
    expect(f.store.advisory(finding.id)?.status).toBe("not_affected");
    expect(f.store.advisory(other.id)).toMatchObject({ status: "ignored", note: "kept" });
    shipped.push({ ...shipped[0]!, name: "example.com/a", purl: "pkg:golang/example.com/a", version: "1.0.7" });
    f.store.refreshAdvisories(new Map([["crowdsec", "1.8.2"]]), shipped); expect(f.store.advisory(finding.id)?.status).toBe("open");
  } finally { f.cleanup(); }
});
test("release comparisons recalculate locally on image upgrade without touching notifier-owned timestamps", () => {
  const f = intelFixture();
  try {
    const release = { component: "nginx", version: "1.30.7", publishedAt: null, url: "https://github.com/nginx/nginx/tree/release-1.30.7" };
    f.store.upsertRelease(release, "1.30.6"); expect(f.store.allReleases()[0]?.isNewer).toBe(true);
    f.db.execute("UPDATE releases SET notified_at=?", [f.now().toISOString()]);
    f.store.refreshReleases(new Map([["nginx", "1.31.7"]])); expect(f.store.allReleases()[0]?.isNewer).toBe(false);
    f.store.upsertRelease(release, "1.31.7"); expect(f.store.allReleases()[0]?.notifiedAt).toBe(f.now().toISOString());
    expect(f.store.allReleases()).toHaveLength(1);
  } finally { f.cleanup(); }
});
test("npm advisory matching follows purl across versioned inventory IDs and considers all installed versions", () => {
  const f = intelFixture();
  try {
    const component = packageComponent("npm", "example", "1.0.0"), upgraded = packageComponent("npm", "example", "1.1.0");
    f.store.upsertAdvisory({ ...finding, component, package: "pkg:npm/example" }, "1.0.0");
    const packages: Package[] = [{ name: "example", purl: "pkg:npm/example", ecosystem: "npm", component: upgraded, version: "1.1.0" }];
    f.store.refreshAdvisories(new Map(), packages); expect(f.store.advisory(finding.id)).toMatchObject({ component: upgraded, status: "fixed_in_image" });
    packages.push({ ...packages[0]!, component, version: "1.0.0" });
    f.store.refreshAdvisories(new Map(), packages); expect(f.store.advisory(finding.id)).toMatchObject({ component, status: "open" });
  } finally { f.cleanup(); }
});
test("not_affected preserves operator notes, refreshes after upgrades/ignore expiry, and reopening is fresh", () => {
  const f = intelFixture();
  const lua: AdvisoryFinding = { ...finding, id: "CVE-2024-25176", component: "luajit", source: "nvd", ranges: [{ introduced: "0", lastAffected: "2.1.0" }] };
  try {
    expect(f.store.upsertAdvisory(lua, "2.1.0")?.fresh).toBe(true);
    f.store.updateAdvisory(lua.id, { note: "Checked the shipped LuaJIT snapshot" });
    expect(f.store.upsertAdvisory(lua, "v2.1-20261023")).toMatchObject({ fresh: false, item: { status: "not_affected", note: "Checked the shipped LuaJIT snapshot" } });
    f.store.refreshAdvisories(new Map([["luajit", "2.1.0"]])); expect(f.store.advisory(lua.id)?.status).toBe("open");
    f.store.refreshAdvisories(new Map([["luajit", "v2.1-20261023"]])); expect(f.store.advisory(lua.id)?.status).toBe("not_affected");
    f.store.updateAdvisory(lua.id, { status: "ignored", ignoredUntil: "2026-10-30T12:00:01Z" });
    f.advance(1000); f.store.refreshAdvisories(new Map([["luajit", "v2.1-20261023"]]));
    expect(f.store.advisory(lua.id)).toMatchObject({ status: "not_affected", ignoredUntil: null, note: "Checked the shipped LuaJIT snapshot" });
    expect(f.store.upsertAdvisory(lua, "2.1.0")?.fresh).toBe(true);
  } finally { f.cleanup(); }
});
