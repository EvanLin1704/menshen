import { expect, test } from "bun:test";
import { gunzipSync, gzipSync } from "node:zlib";
import { archive, compressedLimit, expandedLimit, extract } from "./extractors/apkindex";
import { fixture } from "./testing";
import * as osv from "./extractors/osv";
import { advisoryStatus } from "./matching";

const url = "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/APKINDEX.tar.gz";
function entry(name: string, body: Buffer, type = "0"): Buffer {
  const header = Buffer.alloc(512);
  header.write(name); header.write("0000644\0", 100);
  header.write("0000000\0", 108); header.write("0000000\0", 116);
  header.write(body.length.toString(8).padStart(11, "0") + "\0", 124);
  header.write("00000000000\0", 136); header.fill(32, 148, 156);
  header.write(type, 156); header.write("ustar\0" + "00", 257);
  checksum(header);
  return Buffer.concat([header, body, Buffer.alloc((512 - body.length % 512) % 512)]);
}
function checksum(header: Buffer) {
  header.fill(32, 148, 156);
  header.write(header.reduce((sum, byte) => sum + byte, 0).toString(8).padStart(6, "0") + "\0 ", 148);
}
const tar = (...entries: Buffer[]) => gzipSync(Buffer.concat([...entries, Buffer.alloc(1024)]));

test("APKINDEX emits only the five runtime binaries, including the shipped bundle and C++ alias", async () => {
  const result = extract(await fixture("alpine-main-x86_64.synthetic.tar.gz"), { url });
  expect(result.releases).toEqual([
    { component: "musl", version: "1.2.6-r3", publishedAt: null, url },
    { component: "libgcc", version: "15.2.0-r6", publishedAt: null, url },
    { component: "libstdcxx", version: "15.2.0-r6", publishedAt: null, url },
    { component: "ca-certificates", version: "20261020-r0", publishedAt: null, url },
    { component: "tzdata", version: "2026e-r0", publishedAt: null, url },
  ]);
  const index = archive(await fixture("alpine-main-aarch64.synthetic.tar.gz"));
  const signed = Buffer.concat([gzipSync(entry(".SIGN.RSA.synthetic.rsa.pub", Buffer.from("synthetic signature"))), tar(entry("APKINDEX", index))]);
  expect(extract(signed, { url }).releases?.find((item) => item.component === "libgcc")?.version).toBe("15.2.0-r5");
});
test("APKINDEX rejects malformed gzip, oversize expansion, corrupt/truncated tar and every unsupported archive entry", async () => {
  const good = await fixture("alpine-main-x86_64.synthetic.tar.gz"), index = archive(good);
  const header = entry("APKINDEX", index), badMagic = Buffer.from(header), badChecksum = Buffer.from(header);
  badMagic.write("other!", 257); checksum(badMagic.subarray(0, 512));
  badChecksum[10] = 1;
  const corrupt = Buffer.from(good); corrupt[corrupt.length - 8] = (corrupt[corrupt.length - 8] ?? 0) ^ 1;
  for (const bytes of [Buffer.from("not gzip"), good.subarray(0, -8), corrupt, Buffer.alloc(compressedLimit + 1),
    gzipSync(Buffer.alloc(expandedLimit + 1)), gzipSync(gunzipSync(good).subarray(0, 513)),
    tar(badMagic), tar(badChecksum), tar(entry("../APKINDEX", index)), tar(entry("APKINDEX", index, "2")),
    tar(entry("APKINDEX", index, "x")), tar(entry("APKINDEX", index), entry("APKINDEX", index)),
    tar(entry("DESCRIPTION", Buffer.from("no index"))), tar(entry("random", Buffer.alloc(0)), header),
    gzipSync(Buffer.concat([header, Buffer.alloc(512)])),
    gzipSync(Buffer.concat([header, Buffer.alloc(1024), header])),
  ]) expect(() => extract(bytes, { url })).toThrow();
});
test("APKINDEX validates every package record and fails closed on missing, duplicate or malformed fields", async () => {
  const index = archive(await fixture("alpine-main-x86_64.synthetic.tar.gz")).toString();
  for (const body of ["", index.slice(0, -1), index.replace("P:musl", "P:musl\nP:musl"), index.replace("V:1.2.6-r3", "V:1.2.6-r3\nV:1.2.6-r4"),
    index.replace("V:1.2.6-r3", "V:invalid"), index.replace("P:musl", "P:../../musl"), index.replace("P:musl\n", ""),
    index.replace("P:musl", "P:other-musl"), index + "P:musl\nV:1.2.6-r3\n\n", index.replace("P:busybox", "P:busybox\0"),
    index.replace("V:1.37.0-r0", "V:not-a-version"), "P:" + "x".repeat(65537) + "\n\n",
  ]) expect(() => extract(tar(entry("APKINDEX", Buffer.from(body))), { url })).toThrow();
  expect(() => extract(tar(entry("APKINDEX", Buffer.from([255]))), { url })).toThrow();
});
test("OSV Alpine IDs preserve fetch identity, map to CVEs, and select only the pinned ecosystem's apk range", async () => {
  const batch = osv.batch(await fixture("osv-alpine-batch.synthetic.json"), 5);
  expect(batch).toEqual([["ALPINE-CVE-2099-10001"], [], [], [], []]);
  const context = { component: "musl", version: "1.2.6-r3", now: new Date("2026-11-02T00:00:00Z"), url,
    purl: "pkg:apk/alpine/musl?arch=x86_64&distro=alpine-3.24", packageName: "musl", ecosystem: "Alpine:v3.24" as const };
  const bytes = await fixture("osv-alpine.synthetic.json"), finding = osv.extract(bytes, context).advisories?.[0];
  expect(finding).toMatchObject({ id: "CVE-2099-10001", component: "musl", source: "osv", ranges: [{ introduced: "0", fixed: "1.2.6-r4" }],
    url: "https://osv.dev/vulnerability/ALPINE-CVE-2099-10001" });
  expect(advisoryStatus("musl", "1.2.6-r3", finding?.ranges ?? [])).toBe("open");
  expect(advisoryStatus("musl", "1.2.6-r4", finding?.ranges ?? [])).toBe("fixed_in_image");
  expect(() => osv.extract(bytes, { ...context, ecosystem: "Alpine:v3.25" })).toThrow();
  expect(() => osv.extract(bytes, { ...context, packageName: "gcc" })).toThrow();
});

test("the live Alpine v3.24 x86_64 index parses and yields the five shipped runtime packages", async () => {
  const bytes = new Uint8Array(await Bun.file(new URL("./fixtures/alpine-v3.24-main-x86_64.live-2026-11-02.tar.gz", import.meta.url)).arrayBuffer());
  const result = extract(bytes, { url });
  expect(Object.fromEntries((result.releases ?? []).map((item) => [item.component, item.version]))).toEqual({
    "ca-certificates": "20261020-r0", libgcc: "15.2.0-r5", libstdcxx: "15.2.0-r5", musl: "1.2.6-r3", tzdata: "2026e-r0" });
});
test("a live OSV Alpine record is matched on the pinned branch only: open below its fix, fixed in the shipped musl", async () => {
  const bytes = new Uint8Array(await Bun.file(new URL("./fixtures/osv-alpine-musl.live-2026-11-02.json", import.meta.url)).arrayBuffer());
  const context = (version: string) => ({ component: "musl", version, url: "https://api.osv.dev/v1/vulns/ALPINE-CVE-2025-26519", now: new Date("2026-11-02T00:00:00Z"),
    purl: "pkg:apk/alpine/musl", packageName: "musl", ecosystem: "Alpine:v3.24" }) as Parameters<typeof osv.extract>[1];
  const [old] = osv.extract(bytes, context("1.2.4-r0")).advisories ?? [];
  expect(old?.id).toBe("CVE-2025-26519");
  expect(old?.ranges).toEqual([{ introduced: "0.9.13", fixed: "1.2.5-r10" }]);
  expect(advisoryStatus("musl", "1.2.4-r0", old?.ranges ?? [])).toBe("open");
  expect(advisoryStatus("musl", "1.2.6-r3", old?.ranges ?? [])).toBe("fixed_in_image");
});
