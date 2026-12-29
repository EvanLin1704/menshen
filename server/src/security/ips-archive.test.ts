import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { gzipSync } from "node:zlib";
import { extractIpsRules, verifyIpsArchiveDigest, IpsArchiveError, IPS_ARCHIVE_LIMIT,
  IPS_ARCHIVE_NAME, IPS_EXPANDED_LIMIT, IPS_CHECKSUM_LIMIT } from "./ips-archive";
import { rulesArchive, tarArchive, tarChecksum, tarEntry } from "./ips-archive.testing";

const rules = 'alert tcp any any -> any any (msg:"archive test"; sid:1000001; rev:1;)\n';
const md5 = (bytes: Uint8Array) => createHash("md5").update(bytes).digest("hex");
const extract = (bytes: Uint8Array) => extractIpsRules(bytes, AbortSignal.timeout(10000));

test("IPS archive verifies the compressed digest and accepts bare/filename MD5 formats", () => {
  const archive = rulesArchive(rules), digest = md5(archive);
  for (const checksum of [digest, `${digest}\n`, `${digest.toUpperCase()}\r\n`, `${digest}  ${IPS_ARCHIVE_NAME}\n`,
    `${digest}\t${IPS_ARCHIVE_NAME}\r\n`, ` ${digest}\r\n${IPS_ARCHIVE_NAME} \n`]) {
    expect(verifyIpsArchiveDigest(archive, Buffer.from(checksum))).toBe(digest);
  }
  expect(() => verifyIpsArchiveDigest(archive, Buffer.from("0".repeat(32)))).toThrow("digest mismatch");
  expect(() => verifyIpsArchiveDigest(archive, Buffer.from(md5(Buffer.from(rules))))).toThrow("digest mismatch");
});

test("IPS archive rejects malformed, ambiguous, non-UTF8 and oversized checksum files", () => {
  const archive = rulesArchive(rules), digest = md5(archive);
  for (const checksum of ["", "a".repeat(31), "g".repeat(32), "a".repeat(33), `${digest} emerging-all.rules`,
    `${digest} ../${IPS_ARCHIVE_NAME}`, `${digest} *${IPS_ARCHIVE_NAME}`, `${digest} ${IPS_ARCHIVE_NAME} extra`,
    `${digest}\n${digest}`, `${digest}\0`, `${digest}\v${IPS_ARCHIVE_NAME}`, "a".repeat(IPS_CHECKSUM_LIMIT + 1)]) {
    expect(() => verifyIpsArchiveDigest(archive, Buffer.from(checksum))).toThrow(IpsArchiveError);
  }
  expect(() => verifyIpsArchiveDigest(archive, Buffer.from([255]))).toThrow("invalid format");
  expect(() => verifyIpsArchiveDigest(new Uint8Array(IPS_ARCHIVE_LIMIT + 1), Buffer.from(digest))).toThrow("compressed size limit");
});

for (const format of ["ustar", "gnu"] as const) test(`IPS archive extracts one regular ${format} entry with zero padding`, async () => {
  const bytes = gzipSync(tarArchive(tarEntry(Buffer.from(rules), { format })));
  expect(await extract(bytes)).toEqual(Buffer.from(rules));
  const nulType = tarEntry(Buffer.from(rules), { format }); nulType[156] = 0; tarChecksum(nulType.subarray(0, 512));
  expect(await extract(gzipSync(Buffer.concat([tarArchive(nulType), Buffer.alloc(5120)])))).toEqual(Buffer.from(rules));
});

const malformed: { name: string; archive: () => Buffer; error: string }[] = [
  { name: "second regular entry", archive: () => tarArchive(tarEntry(Buffer.from(rules)), tarEntry(Buffer.from(rules))), error: "exactly one entry" },
  { name: "directory", archive: () => tarArchive(tarEntry(Buffer.alloc(0), { type: "5" })), error: "regular file" },
  ...["dir/emerging-all.rules", "./emerging-all.rules", "../emerging-all.rules", "/emerging-all.rules", "dir\\emerging-all.rules"].map((name) =>
    ({ name: `path ${name}`, archive: () => tarArchive(tarEntry(Buffer.from(rules), { name })), error: "without path components" })),
  { name: "ustar path prefix", archive: () => tarArchive(tarEntry(Buffer.from(rules), { prefix: "dir" })), error: "without path components" },
  { name: "symbolic link", archive: () => tarArchive(tarEntry(Buffer.alloc(0), { type: "2", link: "elsewhere" })), error: "regular file" },
  { name: "hard link", archive: () => tarArchive(tarEntry(Buffer.alloc(0), { type: "1", link: "elsewhere" })), error: "regular file" },
  { name: "link field on regular entry", archive: () => tarArchive(tarEntry(Buffer.from(rules), { link: "elsewhere" })), error: "regular file" },
  ...["x", "g", "L", "K", "S"].map((type) => ({ name: `PAX/GNU extension ${type}`,
    archive: () => tarArchive(tarEntry(Buffer.alloc(0), { type }), tarEntry(Buffer.from(rules))), error: "regular file" })),
  { name: "bad header checksum", archive: () => {
    const tar = tarArchive(tarEntry(Buffer.from(rules))); tar[100] = 49; return tar;
  }, error: "header checksum mismatch" },
  { name: "unsupported header", archive: () => {
    const entry = tarEntry(Buffer.from(rules)); entry.fill(0, 257, 265); tarChecksum(entry.subarray(0, 512)); return tarArchive(entry);
  }, error: "unsupported tar header" },
  { name: "missing terminators", archive: () => tarEntry(Buffer.from(rules)), error: "truncated" },
  { name: "one terminator", archive: () => Buffer.concat([tarEntry(Buffer.from(rules)), Buffer.alloc(512)]), error: "truncated" },
  { name: "partial block", archive: () => tarArchive(tarEntry(Buffer.from(rules))).subarray(0, -1), error: "truncated" },
  { name: "truncated body", archive: () => tarArchive(tarEntry(Buffer.from(rules), { size: 4096 })), error: "truncated" },
  { name: "oversized entry", archive: () => tarArchive(tarEntry(Buffer.alloc(0), { size: IPS_EXPANDED_LIMIT + 1 })), error: "entry exceeds size limit" },
  { name: "non-octal size", archive: () => {
    const entry = tarEntry(Buffer.from(rules)); entry[124] = 57; tarChecksum(entry.subarray(0, 512)); return tarArchive(entry);
  }, error: "invalid tar number" },
  { name: "GNU binary size", archive: () => {
    const entry = tarEntry(Buffer.from(rules)); entry[124] = 128; tarChecksum(entry.subarray(0, 512)); return tarArchive(entry);
  }, error: "invalid tar number" },
  { name: "bad file padding", archive: () => {
    const entry = tarEntry(Buffer.from(rules)); entry[512 + rules.length] = 1; return tarArchive(entry);
  }, error: "invalid padding" },
  { name: "nonzero trailing block", archive: () => {
    const tar = tarArchive(tarEntry(Buffer.from(rules))); tar[tar.length - 1] = 1; return tar;
  }, error: "zero trailing blocks" },
  { name: "hidden entry after terminator", archive: () => Buffer.concat([tarArchive(tarEntry(Buffer.from(rules))), tarEntry(Buffer.from(rules))]), error: "exactly one entry" },
];
for (const item of malformed) test(`IPS archive rejects ${item.name}`, async () => {
  const result = await extract(gzipSync(item.archive())).catch((error: unknown) => error);
  expect(result).toBeInstanceOf(IpsArchiveError); expect(String(result)).toContain(item.error);
});

test("IPS archive rejects invalid/truncated gzip and checks cancellation", async () => {
  const good = rulesArchive(rules), corrupt = Buffer.from(good); corrupt[corrupt.length - 8] = (corrupt.at(-8) ?? 0) ^ 255;
  for (const bytes of [Buffer.from("not gzip"), good.subarray(0, -1), corrupt]) {
    expect(await extract(bytes).catch(String)).toContain("gzip is invalid or truncated");
  }
  expect(await extractIpsRules(good, AbortSignal.abort()).catch((error: unknown) => error)).toBeInstanceOf(Error);
});

test("IPS archive stops a gzip bomb at the 128 MiB expanded stream cap", async () => {
  const bomb = gzipSync(Buffer.alloc(IPS_EXPANDED_LIMIT + 1));
  expect(bomb.length).toBeLessThan(IPS_ARCHIVE_LIMIT);
  expect(await extract(bomb).catch(String)).toContain("expanded size limit");
});
