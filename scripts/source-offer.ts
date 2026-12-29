const image = new URL("../image/", import.meta.url);
export const offerPath = new URL("SOURCE-OFFER.md", image);

type HashedKind = "upstream" | "recipe" | "recipe-file";
export interface HashedFile {
  name: string;
  kind: HashedKind;
  url: string;
  sha256: string;
}
export interface GitFile {
  name: string;
  kind: "git-archive";
  url: string;
  commit: string;
  rootFiles: boolean;
  include: string[];
  exclude: string[];
}
type SourceFile = HashedFile | GitFile;
export interface SourceOffer {
  contact: string;
  components: Record<string, { files: SourceFile[] }>;
}

export const sha256Pattern = /^[0-9a-f]{64}$/;
export const commitPattern = /^[0-9a-f]{40}$/;
export const filenamePattern = /^(?!\.{1,2}$)[A-Za-z0-9_.+-]+$/;

export function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

export function isHttps(value: unknown): value is string {
  if (typeof value !== "string" || !value.startsWith("https://") || !URL.canParse(value)) return false;
  const url = new URL(value);
  return url.username === "" && url.password === "";
}

export async function readPins(): Promise<Map<string, string>> {
  const pins = new Map<string, string>();
  for (const line of (await Bun.file(new URL("versions.env", image)).text()).split(/\r?\n/)) {
    if (line.trim() === "" || line.trimStart().startsWith("#")) continue;
    const [, key, value] = /^([A-Z][A-Z0-9_]*)='([^']*)'$/.exec(line) ?? [];
    if (key === undefined || value === undefined || pins.has(key)) {
      throw new Error(`Invalid or duplicate pin: ${line}`);
    }
    pins.set(key, value);
  }
  return pins;
}

export function pin(pins: ReadonlyMap<string, string>, key: string): string {
  const value = pins.get(key);
  if (value === undefined || value.trim() === "") throw new Error(`Missing pin: ${key}`);
  return value;
}

export function alpineBranch(pins: ReadonlyMap<string, string>): string {
  const apk = pin(pins, `APK_${pin(pins, "MUSL_APK")}_URL`);
  const branch = /^\/alpine\/(v\d+\.\d+)\//.exec(new URL(apk).pathname)?.[1];
  if (!branch) throw new Error("Missing Alpine branch in MUSL APK pin.");
  return branch;
}

export function componentName(key: string): string {
  return key.toLowerCase().replaceAll("_", "-");
}

export function componentLicence(key: string, pins: ReadonlyMap<string, string>): string {
  const licence = pin(pins, `${key}_LICENCE`);
  return key === "BUN_MUSL" ? `LGPL-2.0-or-later (JavaScriptCore), LGPL-2.1-or-later (tinycc), ${licence} (Bun)` : licence;
}

export function isPathList(value: unknown): value is string[] {
  return Array.isArray(value) && value.every((path: unknown) =>
    typeof path === "string" && path.split("/").every((part) => filenamePattern.test(part)))
    && new Set(value).size === value.length;
}

function parseFile(value: unknown, key: string): SourceFile {
  if (!isRecord(value)) throw new Error(`Invalid source file: ${key}`);
  const { name, kind, url, sha256, commit, rootFiles, include, exclude } = value;
  if (typeof name !== "string" || !filenamePattern.test(name) || !isHttps(url)) {
    throw new Error(`Invalid source filename or HTTPS URL: ${key}`);
  }
  if (kind === "git-archive" && sha256 === undefined && typeof commit === "string" && commitPattern.test(commit)
      && typeof rootFiles === "boolean" && isPathList(include) && isPathList(exclude)) {
    return { name, kind, url, commit, rootFiles, include, exclude };
  }
  if ((kind === "upstream" || kind === "recipe" || kind === "recipe-file")
      && typeof sha256 === "string" && sha256Pattern.test(sha256)) {
    return { name, kind, url, sha256 };
  }
  throw new Error(`Invalid source entry: ${key}/${name}`);
}

function checkAlpineFiles(key: string, files: SourceFile[], pins: ReadonlyMap<string, string>): void {
  const recipeUrl = pin(pins, `${key}_APORTS_URL`);
  const recipes = files.filter((file) => file.kind === "recipe");
  if (recipes.length !== 1 || recipes[0]?.name !== "APKBUILD" || recipes[0].url !== recipeUrl
      || !/^https:\/\/raw\.githubusercontent\.com\/alpinelinux\/aports\/[0-9a-f]{40}\/(?:main|community)\/[^/]+\/APKBUILD$/.test(recipeUrl)) {
    throw new Error(`Missing or stale APKBUILD source: ${key}`);
  }
  for (const file of files) {
    if (file.kind === "git-archive" || (file.kind === "recipe-file" && file.url !== new URL(file.name, recipeUrl).href)) {
      throw new Error(`Unexpected Alpine recipe file: ${key}/${file.name}`);
    }
  }
  const sourceUrl = pin(pins, `${key}_SOURCE_URL`);
  const sourceHash = pins.get(`${key}_SOURCE_SHA256`);
  const basename = new URL(sourceUrl).pathname.split("/").at(-1);
  const aliased = /^v(\d[\w.]*)\.tar\.gz$/.exec(basename ?? "");
  const sourceName = aliased ? `${recipeUrl.split("/").at(-2)}-${aliased[1]}.tar.gz` : basename;
  const mirror = `https://distfiles.alpinelinux.org/distfiles/${alpineBranch(pins)}/${sourceName}`;
  const pinned = files.filter((file): file is HashedFile =>
    file.kind === "upstream" && (file.url === sourceUrl || file.url === mirror));
  const [upstream] = pinned;
  if (pinned.length !== 1 || !upstream || upstream.name !== sourceName
      || (sourceHash !== undefined && upstream.sha256 !== sourceHash)) {
    throw new Error(`Missing or stale upstream source pin: ${key}`);
  }
}

function checkBunFiles(files: SourceFile[], pins: ReadonlyMap<string, string>, runtime: unknown): void {
  const licences = isRecord(runtime) ? runtime["BUN_MUSL"] : undefined;
  if (!isRecord(licences)) throw new Error("Missing Bun runtime licence sources.");
  const webkit = files.find((file) => file.kind === "git-archive");
  const tinycc = files.find((file) => file.kind === "upstream" && file.name.startsWith("tinycc-"));
  const tag = `bun-v${pin(pins, "BUN_MUSL_VERSION")}`;
  const bun = files.find((file) => file.kind === "upstream" && file.name === `${tag}.tar.gz`);
  const webkitLicences = Object.entries(licences).filter(([name]) => name.startsWith("bun-webkit/"));
  if (files.length !== 3 || !webkit || !webkit.rootFiles || webkit.url !== "https://github.com/oven-sh/WebKit.git"
      || webkit.name !== `WebKit-${webkit.commit}.tar.gz`
      || webkitLicences.length === 0 || webkitLicences.some(([, entry]) => !isRecord(entry)
        || typeof entry["url"] !== "string" || !entry["url"].startsWith(`https://raw.githubusercontent.com/oven-sh/WebKit/${webkit.commit}/`))) {
    throw new Error("Missing or stale WebKit source pin.");
  }
  const tinyccLicence = licences["bun-tinycc/COPYING"];
  const tinyccCommit = isRecord(tinyccLicence) && typeof tinyccLicence["url"] === "string"
    ? /^https:\/\/raw\.githubusercontent\.com\/oven-sh\/tinycc\/([0-9a-f]{40})\/COPYING$/.exec(tinyccLicence["url"])?.[1] : undefined;
  if (!tinyccCommit || tinycc?.name !== `tinycc-${tinyccCommit}.tar.gz`
      || tinycc.url !== `https://codeload.github.com/oven-sh/tinycc/tar.gz/${tinyccCommit}`) {
    throw new Error("Missing or stale tinycc source pin.");
  }
  if (bun?.url !== `https://codeload.github.com/oven-sh/bun/tar.gz/refs/tags/${tag}`) {
    throw new Error("Missing or stale Bun source pin.");
  }
}

export async function readSourceOffer(pins: ReadonlyMap<string, string>, runtime: unknown): Promise<SourceOffer> {
  const data: unknown = await Bun.file(new URL("source-offer.json", image)).json();
  if (!isRecord(data) || !isHttps(data["contact"]) || !isRecord(data["components"])) {
    throw new Error("Invalid source offer manifest.");
  }
  const expected = new Set(`${pin(pins, "RUNTIME_APKS")} ${pin(pins, "SURICATA_RUNTIME_APKS")}`.split(/\s+/)
    .filter((key) => pin(pins, `${key}_LICENCE`).includes("GPL")));
  expected.add("BUN_MUSL");
  const components: SourceOffer["components"] = {};
  for (const [key, entry] of Object.entries(data["components"])) {
    if (!expected.delete(key) || !isRecord(entry) || !Array.isArray(entry["files"])) {
      throw new Error(`Unexpected or invalid source offer component: ${key}`);
    }
    const files = entry["files"].map((file: unknown) => parseFile(file, key));
    if (new Set(files.map((file) => file.name)).size !== files.length) throw new Error(`Duplicate source file: ${key}`);
    if (key === "BUN_MUSL") checkBunFiles(files, pins, runtime);
    else checkAlpineFiles(key, files, pins);
    Object.assign(components, { [key]: { files } });
  }
  if (expected.size > 0) throw new Error(`Missing source offer components: ${[...expected].join(", ")}`);
  return { contact: data["contact"], components };
}

const begin = "<!-- BEGIN GENERATED: bun scripts/source-archive.ts render-offer -->";
const end = "<!-- END GENERATED -->";

function countLabel(count: number, singular: string, plural = `${singular}s`): string {
  return `${count} ${count === 1 ? singular : plural}`;
}

export function renderOffer(text: string, offer: SourceOffer, pins: ReadonlyMap<string, string>): string {
  const parts = text.split(begin);
  const before = parts[0];
  const after = parts[1]?.split(end);
  if (before === undefined || parts.length !== 2 || after?.length !== 2) {
    throw new Error("Missing or duplicate source offer generation markers.");
  }
  if (!before.includes(`open an issue at ${offer.contact} and name the release`)) {
    throw new Error("Missing or stale source offer contact.");
  }
  const rows = ["| Component | Version | Licence | Source kept |", "| --- | --- | --- | --- |"];
  for (const [key, { files }] of Object.entries(offer.components)) {
    const version = pin(pins, `${key}_VERSION`);
    const licence = componentLicence(key, pins);
    let name = componentName(key);
    let kept: string;
    if (key === "BUN_MUSL") {
      const webkit = files.find((file) => file.kind === "git-archive");
      const tinycc = files.find((file) => file.kind === "upstream" && file.name.startsWith("tinycc-"));
      if (!webkit || !tinycc) throw new Error("Missing Bun library sources.");
      name = `npc (Bun ${version} runtime: JavaScriptCore, WTF, bmalloc, tinycc)`;
      kept = `WebKit ${webkit.commit.slice(0, 8)} (JavaScriptCore, WTF, bmalloc, build system), tinycc ${tinycc.name.slice(7, 15)}, Bun bun-v${version}`;
    } else {
      const upstream = files.filter((file) => file.kind === "upstream").length;
      const recipeFiles = files.filter((file) => file.kind === "recipe-file");
      const patches = recipeFiles.filter((file) => /[._]patch$/.test(file.name)).length;
      const extras = [];
      if (patches > 0) extras.push(countLabel(patches, "patch", "patches"));
      if (recipeFiles.length > patches) extras.push(countLabel(recipeFiles.length - patches, "recipe file"));
      const archives = upstream === 1 ? "upstream archive" : countLabel(upstream, "upstream archive");
      kept = extras.length > 0 ? `${archives}, Alpine recipe and ${extras.join(" and ")}` : `${archives} and Alpine recipe`;
    }
    rows.push(`| ${name} | ${version} | ${licence} | ${kept} |`);
  }
  return `${before}${begin}\n\n${rows.join("\n")}\n\n${end}${after[1] ?? ""}`;
}
