import { expect, test } from "bun:test";
import { existsSync, readFileSync, readdirSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
// eslint-disable-next-line security/detect-non-literal-fs-filename -- Paths come from fixed document folders of this repository.
const read = (path: string) => readFileSync(join(root, path), "utf8");
// eslint-disable-next-line security/detect-non-literal-fs-filename -- Fixed document folders of this repository.
const pages = (folder: string) => readdirSync(join(root, folder)).filter((name) => name.endsWith(".md")).sort();
const cjk = /[\p{Script=Han}\p{Script=Hiragana}\p{Script=Katakana}]/u;

function structure(text: string, depth = 0) {
  const lines = text.split("\n"), headings: number[] = [], code: string[] = [];
  let fence = false, rows = 0, items = 0, block: string[] = [];
  for (const line of lines) {
    if (/^\s*```/.test(line)) { if (fence) { code.push(block.join("\n")); block = []; } fence = !fence; continue; }
    if (fence) { block.push(line.replace(/\s*#\s.*$/, "")); continue; }
    const heading = /^(#+) /.exec(line);
    if (heading) headings.push(heading[1]!.length - depth);
    if (/^\s*\|/.test(line)) rows++;
    if (/^\s*(?:[-*]|\d+\.) /.test(line)) items++;
  }
  return { headings, code, rows, items };
}
const prose = (text: string) => text.replace(/```[\s\S]*?```/g, "").replace(/`[^`\n]*`/g, "");
const slug = (heading: string) => heading.toLowerCase().replace(/[^\p{L}\p{N}\s_-]/gu, "").trim().replace(/\s/g, "-");
const anchors = (text: string) => new Set([...text.replace(/```[\s\S]*?```/g, "").matchAll(/^#+ (.+)$/gm)].map(([, title]) => slug(title!.replace(/[*`]/g, "").replace(/\[([^\]]*)\]\([^)]*\)/g, "$1"))));

const pairs = [["README.zh-TW.md", "README.md"], ...pages("docs/guide").map((name) => [`docs/guide/${name}`, `docs/guide/en/${name}`])] as [string, string][];
const bilingual = ["release/README.md", ...pages("docs/releases").filter((name) => !/^v0\.(1\.\d+|2\.[0-7])\.md$/.test(name)).map((name) => `docs/releases/${name}`)];

test("every Chinese guide page has its English page and the other way round", () => {
  expect(pages("docs/guide/en")).toEqual(pages("docs/guide")); expect(pairs.length).toBeGreaterThan(11);
});
test.each(pairs)("%s and %s have the same structure, and link to each other", (chinese, english) => {
  const zh = read(chinese), en = read(english);
  expect(structure(en)).toEqual(structure(zh));
  expect(zh.split("\n")).toContain(`繁體中文 | [English](${chinese === "README.zh-TW.md" ? "README.md" : `en/${chinese.split("/").at(-1)!}`})`);
  expect(en).toMatch(/^\[繁體中文\]\([^)]+\) \| English$/m);
  expect(prose(en).split("\n").filter((line) => cjk.test(line) && !/^\[繁體中文\]/.test(line) && !/Menshen.*門神/.test(line))).toEqual([]);
});
test.each(bilingual)("%s holds the Chinese text and the same text in English", (path) => {
  const [chinese = "", english = "", ...rest] = read(path).split(/\n---\n+## English\n/);
  expect(rest).toEqual([]); expect(english.trim()).not.toBe("");
  const zh = structure(chinese), en = structure(english, 1);
  expect({ ...en, headings: [1, ...en.headings] }).toEqual(zh);
  expect(prose(english).split("\n").filter((line) => cjk.test(line))).toEqual([]);
});
test("every relative link and heading anchor in the user documents exists", () => {
  const broken: string[] = [];
  for (const path of [...pairs.flat(), ...bilingual]) for (const [, link = ""] of read(path).matchAll(/\]\(([^)\s]+)\)/g)) {
    if (/^(?:https?:|mailto:)/.test(link)) continue;
    const [file = "", anchor] = link.split("#"), target = file ? join(dirname(path), file) : path;
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Link targets of this repository's own documents.
    if (!existsSync(join(root, target))) broken.push(`${path}: ${link}`);
    else if (anchor && !anchors(read(target)).has(decodeURIComponent(anchor))) broken.push(`${path}: ${link}`);
  }
  expect(broken).toEqual([]);
});
