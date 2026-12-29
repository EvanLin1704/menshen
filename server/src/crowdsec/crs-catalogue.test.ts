import { expect, test } from "bun:test";
import { join } from "node:path";
import type { WafCategoryKey } from "@npc/shared";
import { createTestLayout, unsafeSymlinkForTest } from "../testing/fixtures";
import { CRS_FILE_LIMIT, createCrsCatalogue, parseCrsFile } from "./crs-catalogue";

const fixtures: [string, WafCategoryKey, number[]][] = [
  ["REQUEST-911-METHOD-ENFORCEMENT.conf", "method", [1, 0, 0, 0]],
  ["REQUEST-913-SCANNER-DETECTION.conf", "scanner", [3, 2, 0, 0]],
  ["REQUEST-941-APPLICATION-ATTACK-XSS.conf", "xss", [25, 8, 0, 0]],
  ["REQUEST-942-APPLICATION-ATTACK-SQLI.conf", "sqli", [19, 32, 7, 2]],
];
for (const [name, category, counts] of fixtures) test(`installed CRS fixture: ${name}`, async () => {
  const text = await Bun.file(new URL(`./fixtures/crs/${name}`, import.meta.url)).text();
  const parsed = parseCrsFile(text, category);
  expect(parsed.crsVersion).toBe("4.0.0-rc1");
  expect([1, 2, 3, 4].map((level) => parsed.rules.filter((rule) => rule.paranoia === level).length)).toEqual(counts);
  expect(parsed.rules.every((rule) => rule.category === category)).toBe(true);
  expect(parseCrsFile(text.replaceAll(",    ", ",\\\n    "), category)).toEqual(parsed);
});

const rule = `SecRule ARGS "@rx attack" "id:941100,phase:2,tag:'paranoia-level/1',ver:'OWASP_CRS/4.0.0-rc1'"`;
test("only statement actions count; comments, control rules, incomplete/oversized statements and hostile text are bounded", () => {
  const text = `# ${rule}\nSecAction "id:1,pass,nolog"\nSecRule ARGS "id:2,tag:'paranoia-level/3'" "id:3,pass"\n${rule}\n` +
    `SecAction "id:4,tag:'paranoia-level/2',msg:'id:5,tag:paranoia-level/4'"\n` +
    `SecAction "id:6,tag:'paranoia-level/4',msg:'unterminated"\n` +
    `SecRule ARGS "${"x".repeat(300000)}" "id:7,tag:'paranoia-level/1'"\n` +
    `SecAction "id:8,tag:'paranoia-level/2'" \\\n`;
  expect(parseCrsFile(text, "xss").rules.map((rule) => rule.id)).toEqual(["941100", "4"]);
  expect(() => parseCrsFile("x".repeat(CRS_FILE_LIMIT + 1), "xss")).toThrow("limit");
  expect(parseCrsFile("\\\n".repeat(200000) + "x", "xss").rules).toEqual([]);
});
test("reader caches by file metadata, sees edits/removals, rejects symlinks and oversized corpora", () => {
  const f = createTestLayout(), root = join(f.config.dataDir, "rules"), path = join(root, "REQUEST-941-XSS.conf");
  let reads = 0;
  const reader = createCrsCatalogue({ ...f.files, readFile(path, limit) { reads++; return f.files.readFile(path, limit); } }, () => root);
  try {
    expect(reader.read()).toEqual({ crsVersion: null, rules: [] });
    f.files.mkdir(root); f.files.writeText(path, rule);
    expect(reader.read().rules).toHaveLength(1); reader.read(); expect(reads).toBe(1);
    f.files.writeText(path, rule.replace("941100", "9411010"));
    expect(reader.read().rules[0]?.id).toBe("9411010"); expect(reads).toBe(2);
    f.files.writeText(join(root, "REQUEST-941-OTHER.conf"), rule.replace("941100", "9411010"));
    expect(() => reader.read()).toThrow("Duplicate"); f.files.remove(join(root, "REQUEST-941-OTHER.conf"));
    f.files.writeText(path, "x".repeat(CRS_FILE_LIMIT + 1)); expect(() => reader.read()).toThrow("limit");
    f.files.remove(path); expect(reader.read().rules).toEqual([]);
    unsafeSymlinkForTest("/etc/passwd", path); expect(() => reader.read()).toThrow("symlink");
  } finally { f.cleanup(); }
});
test("the installed rules that block ordinary content are listed at level 2", () => {
  const f = createTestLayout(); const directory = join(f.config.dataDir, "crs"); f.files.mkdir(directory);
  const line = (id: string) => `SecRule ARGS "@rx x" "id:${id},phase:2,tag:'paranoia-level/1',ver:'OWASP_CRS/4.0.0-rc1'"\n`;
  try {
    f.files.writeText(join(directory, "REQUEST-920-PROTOCOL-ENFORCEMENT.conf"), line("920420") + line("920430"));
    f.files.writeText(join(directory, "REQUEST-941-APPLICATION-ATTACK-XSS.conf"), line("941310") + line("941100"));
    expect(createCrsCatalogue(f.files, () => directory).read().rules.map(({ id, paranoia }) => [id, paranoia])).toEqual([["920420", 2], ["920430", 1], ["941100", 1], ["941310", 2]]);
  } finally { f.cleanup(); }
});
test("a rule's own message is read from the file of its category, without control characters", () => {
  const f = createTestLayout(), root = join(f.config.dataDir, "rules"), reader = createCrsCatalogue(f.files, () => root);
  try {
    expect(reader.message("941100")).toBeNull();
    f.files.mkdir(root); f.files.writeText(join(root, "REQUEST-941-XSS.conf"), `${rule}\nSecRule ARGS "@rx x" "id:941110,phase:2,msg:'XSS\u202e Filter',tag:'paranoia-level/1'"\n`);
    expect(reader.message("941110")).toBe("XSS Filter"); expect(reader.message("941100")).toBeNull(); expect(reader.message("942100")).toBeNull();
    expect(() => reader.message("../etc")).toThrow();
  } finally { f.cleanup(); }
});
