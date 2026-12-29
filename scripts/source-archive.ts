import { constants } from "node:fs";
import { chmod, copyFile, link, lstat, mkdir, mkdtemp, readdir, rename, rm } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import {
  commitPattern, componentLicence, componentName, filenamePattern, isHttps, isPathList, isRecord,
  offerPath, pin, readPins, readSourceOffer, renderOffer, sha256Pattern,
} from "./source-offer";
import type { GitFile, HashedFile } from "./source-offer";

type BlobInfo = { sha256: string; size: number };
type ArchivedFile = (HashedFile | GitFile) & BlobInfo;
type ReleaseComponent = { name: string; version: string; licence: string; files: ArchivedFile[] };
type Release = { commit: string; created: string; contact: string; offer: string; components: Record<string, ReleaseComponent> };
const repo = join(import.meta.dirname, "..");
const store = resolve(process.env["NPC_SOURCE_ARCHIVE"] || join(homedir(), "npc-source-archive"));
const blobs = join(store, "blobs");
const releases = join(store, "releases");

export function parseSha512sums(recipe: string): Map<string, string> {
  const block = /^sha512sums=(["'])([\s\S]*?)\1[ \t]*\r?$/m.exec(recipe)?.[2];
  if (!block?.trim()) throw new Error("Missing APKBUILD sha512sums.");
  const sums = new Map<string, string>();
  for (const line of block.trim().split(/\r?\n/)) {
    const [, hash, name] = /^\s*([0-9a-f]{128})\s+([^\s]+)\s*$/.exec(line) ?? [];
    if (!hash || !name || !filenamePattern.test(name) || sums.has(name)) {
      throw new Error(`Invalid or duplicate APKBUILD checksum: ${line}`);
    }
    sums.set(name, hash);
  }
  return sums;
}

export function checkRecipeVersion(recipe: string, version: string): void {
  const pkgver = /^pkgver=(["']?)([\w.+-]+)\1[ \t]*\r?$/m.exec(recipe)?.[2];
  const pkgrel = /^pkgrel=(["']?)(\d+)\1[ \t]*\r?$/m.exec(recipe)?.[2];
  if (!pkgver || !pkgrel || `${pkgver}-r${pkgrel}` !== version) {
    throw new Error(`APKBUILD version mismatch: expected ${version}, got ${pkgver ?? "?"}-r${pkgrel ?? "?"}`);
  }
}

export function manifestDecision(head: string, tag: string | undefined, existing: "missing" | "same" | "different") {
  if (tag !== undefined && tag !== head) return "skip";
  if (existing === "same") return "keep";
  if (tag !== undefined && existing === "different") return "frozen";
  return "write";
}

function hasCode(error: unknown, code: string): boolean {
  return isRecord(error) && error["code"] === code;
}

async function fileStat(path: string) {
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Archive and export paths are confined to the selected directories.
    const stat = await lstat(path);
    if (!stat.isFile()) throw new Error(`Expected a regular file: ${path}`);
    return stat;
  } catch (error) {
    if (hasCode(error, "ENOENT")) return undefined;
    throw error;
  }
}

async function hashFile(path: string, algorithm: "sha256" | "sha512"): Promise<string> {
  const hash = new Bun.CryptoHasher(algorithm);
  for await (const chunk of Bun.file(path).stream()) hash.update(chunk);
  return hash.digest("hex");
}

async function verifyBlob(file: BlobInfo, path = join(blobs, file.sha256)): Promise<number> {
  const stat = await fileStat(path);
  if (!stat) throw new Error(`Missing source blob: ${path}`);
  if (stat.size !== file.size || await hashFile(path, "sha256") !== file.sha256) {
    throw new Error(`Changed source blob: ${path}`);
  }
  return stat.size;
}

async function httpsDownload(url: string, path: string): Promise<void> {
  const signal = AbortSignal.timeout(900_000);
  for (let redirects = 0; redirects <= 10; redirects++) {
    if (!isHttps(url)) throw new Error("Source download redirected outside HTTPS.");
    const response = await fetch(url, { redirect: "manual", signal });
    if (response.ok && response.body) {
      await Bun.write(path, response);
      return;
    }
    await response.body?.cancel();
    const location = response.headers.get("location");
    if (![301, 302, 303, 307, 308].includes(response.status) || location === null) {
      throw new Error(`HTTP ${response.status} at ${url}`);
    }
    url = new URL(location, url).href;
  }
  throw new Error("Too many source download redirects.");
}

async function storeBlob(temporary: string, hash: string): Promise<number> {
  const size = (await Bun.file(temporary).stat()).size;
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- The temporary file lives in a private staging directory.
  await chmod(temporary, 0o444);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Both paths are within the blob store and the destination is a computed digest.
  await rename(temporary, join(blobs, hash));
  return size;
}

async function fetchFile(file: HashedFile): Promise<{ file: ArchivedFile; newBytes: number }> {
  const saved = await fileStat(join(blobs, file.sha256));
  if (saved) {
    const size = await verifyBlob({ sha256: file.sha256, size: saved.size });
    return { file: { ...file, size }, newBytes: 0 };
  }
  const directory = await mkdtemp(join(blobs, ".download-"));
  const path = join(directory, "file");
  try {
    for (let retries = 0; ; retries++) {
      try {
        await httpsDownload(file.url, path);
        if (await hashFile(path, "sha256") !== file.sha256) throw new Error("SHA-256 mismatch");
        break;
      } catch (error) {
        if (retries === 3) throw new Error(`Failed to download ${file.name} from ${file.url}: ${String(error)}`);
        await Bun.sleep(250 * 2 ** retries);
      }
    }
    const size = await storeBlob(path, file.sha256);
    return { file: { ...file, size }, newBytes: size };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

async function command(tool: string, args: string[], cwd: string, input?: string, optional = false): Promise<string | undefined> {
  const executable = Bun.which(tool);
  if (!executable || !isAbsolute(executable)) throw new Error(`Missing executable on PATH: ${tool}`);
  const child = Bun.spawn([executable, ...args], {
    cwd, stdin: input === undefined ? "ignore" : new Blob([input]), stdout: "pipe", stderr: "pipe",
  });
  const [status, stdout, stderr] = await Promise.all([
    child.exited, new Response(child.stdout).text(), new Response(child.stderr).text(),
  ]);
  if (status === 0) return stdout;
  if (status === 1 && optional) return undefined;
  throw new Error(`${tool} ${args.join(" ")} failed (${status}): ${stderr.trim()}`);
}

function validateRelease(value: unknown, path: string): Release {
  if (!isRecord(value) || typeof value["commit"] !== "string" || !commitPattern.test(value["commit"])
      || typeof value["created"] !== "string" || !isHttps(value["contact"]) || typeof value["offer"] !== "string"
      || !isRecord(value["components"]) || !Object.keys(value["components"]).length) {
    throw new Error(`Invalid release manifest: ${path}`);
  }
  const names = new Set<string>();
  for (const component of Object.values(value["components"])) {
    if (!isRecord(component) || typeof component["name"] !== "string" || !filenamePattern.test(component["name"])
        || names.has(component["name"]) || typeof component["version"] !== "string"
        || typeof component["licence"] !== "string" || !Array.isArray(component["files"]) || !component["files"].length) {
      throw new Error(`Invalid release component: ${path}`);
    }
    names.add(component["name"]);
    const files = new Set<string>();
    for (const file of component["files"] as unknown[]) {
      if (!isRecord(file) || typeof file["name"] !== "string" || !filenamePattern.test(file["name"])
          || files.has(file["name"]) || typeof file["sha256"] !== "string" || !sha256Pattern.test(file["sha256"])
          || typeof file["size"] !== "number" || !Number.isSafeInteger(file["size"]) || file["size"] < 0 || !isHttps(file["url"])) {
        throw new Error(`Invalid archived file: ${path}/${component["name"]}`);
      }
      if (file["kind"] === "git-archive") {
        if (typeof file["commit"] !== "string" || !commitPattern.test(file["commit"]) || typeof file["rootFiles"] !== "boolean"
            || !isPathList(file["include"]) || !isPathList(file["exclude"])) {
          throw new Error(`Invalid git archive: ${path}/${file["name"]}`);
        }
      } else if (file["kind"] !== "upstream" && file["kind"] !== "recipe" && file["kind"] !== "recipe-file") {
        throw new Error(`Invalid archived file kind: ${path}/${file["name"]}`);
      }
      files.add(file["name"]);
    }
  }
  return value as unknown as Release;
}

async function readRelease(path: string): Promise<Release> {
  if (!(await fileStat(path))) throw new Error(`Missing release manifest: ${path}`);
  return validateRelease(await Bun.file(path).json(), path);
}

async function readReleases(): Promise<Release[]> {
  let entries: string[];
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- List manifests under the operator's selected archive store.
    entries = await readdir(releases);
  } catch (error) {
    if (hasCode(error, "ENOENT")) return [];
    throw error;
  }
  return Promise.all(entries.filter((name) => name.endsWith(".json")).sort().map((name) => readRelease(join(releases, name))));
}

async function buildGitArchive(file: GitFile, previous: Release[]): Promise<{ file: ArchivedFile; newBytes: number }> {
  for (const release of previous) {
    for (const component of Object.values(release.components)) {
      for (const archived of component.files) {
        if (archived.kind === "git-archive" && archived.commit === file.commit && archived.url === file.url
            && archived.rootFiles === file.rootFiles && JSON.stringify(archived.include) === JSON.stringify(file.include)
            && JSON.stringify(archived.exclude) === JSON.stringify(file.exclude)
            && await fileStat(join(blobs, archived.sha256))) {
          const size = await verifyBlob(archived);
          return { file: { ...file, size, sha256: archived.sha256 }, newBytes: 0 };
        }
      }
    }
  }
  const clone = await mkdtemp(join(tmpdir(), "npc-source-git-"));
  try {
    await command("git", ["init", "--quiet", "--template="], clone);
    await command("git", ["remote", "add", "origin", file.url], clone);
    const rootPatterns = file.rootFiles ? ["/*", "!/*/"] : [];
    const patterns = [...rootPatterns, ...file.include.map((path) => `/${path}`),
      ...file.exclude.map((path) => `!/${path}`), "/**/.gitattributes"];
    await command("git", ["sparse-checkout", "set", "--no-cone", "--stdin"], clone, `${patterns.join("\n")}\n`);
    await command("git", ["-c", "http.followRedirects=false", "fetch", "--depth=1", "--filter=blob:none", "origin", file.commit], clone);
    await command("git", ["-c", "http.followRedirects=false", "checkout", "--quiet", "--detach", file.commit], clone);

    const roots: string[] = [];
    if (file.rootFiles) {
      const tree = await command("git", ["ls-tree", "-z", file.commit], clone);
      for (const entry of tree?.split("\0") ?? []) {
        const [, name] = /^\d+ blob [0-9a-f]+\t([\s\S]+)$/.exec(entry) ?? [];
        if (name !== undefined) roots.push(`:(literal)${name}`);
      }
    }
    const prefix = `WebKit-${file.commit}/`;
    const staging = await mkdtemp(join(blobs, ".archive-"));
    try {
      const path = join(staging, file.name);
      await command("git", ["-c", "http.followRedirects=false", "archive", "--worktree-attributes", "--format=tar.gz", `--prefix=${prefix}`,
        "-o", path, file.commit, "--", ...roots, ...file.include, ...file.exclude.map((item) => `:(exclude)${item}`)], clone);
      const members = await command("tar", ["-tzf", path], clone);
      if (!members?.split("\n").includes(`${prefix}Source/JavaScriptCore/COPYING.LIB`)) {
        throw new Error("WebKit archive lacks Source/JavaScriptCore/COPYING.LIB.");
      }
      const sha256 = await hashFile(path, "sha256");
      const size = await storeBlob(path, sha256);
      return { file: { ...file, sha256, size }, newBytes: size };
    } finally {
      await rm(staging, { recursive: true, force: true });
    }
  } finally {
    await rm(clone, { recursive: true, force: true });
  }
}

async function checkAlpineArchive(key: string, component: ReleaseComponent): Promise<void> {
  const recipe = component.files.find((file) => file.kind === "recipe");
  if (!recipe) throw new Error(`Missing archived recipe: ${key}`);
  const text = await Bun.file(join(blobs, recipe.sha256)).text();
  checkRecipeVersion(text, component.version);
  const sums = parseSha512sums(text);
  for (const file of component.files) {
    if (file === recipe) continue;
    const expected = sums.get(file.name);
    if (expected === undefined) throw new Error(`Unexpected APKBUILD source: ${key}/${file.name}`);
    if (await hashFile(join(blobs, file.sha256), "sha512") !== expected) {
      throw new Error(`APKBUILD SHA-512 mismatch: ${key}/${file.name}`);
    }
    sums.delete(file.name);
  }
  if (sums.size > 0) throw new Error(`Missing APKBUILD files: ${key}/${[...sums.keys()].join(", ")}`);
}

async function checkBunArchive(component: ReleaseComponent): Promise<void> {
  const tag = `bun-v${component.version}`;
  const bun = component.files.find((file) => file.name === `${tag}.tar.gz`);
  const webkit = component.files.find((file) => file.kind === "git-archive");
  const tinycc = component.files.find((file) => file.name.startsWith("tinycc-"));
  if (!bun || !webkit || !tinycc) throw new Error("Missing Bun sources.");
  const deps = `bun-${tag}/scripts/build/deps`;
  const content = await command("tar", ["-xOzf", join(blobs, bun.sha256), `${deps}/webkit.ts`, `${deps}/tinycc.ts`], repo);
  const webkitVersion = /\bconst WEBKIT_VERSION\s*=\s*["']([0-9a-f]{40})["']/.exec(content ?? "")?.[1];
  const tinyccCommit = /\bconst TINYCC_COMMIT\s*=\s*["']([0-9a-f]{40})["']/.exec(content ?? "")?.[1];
  if (webkitVersion !== webkit.commit || tinycc.name !== `tinycc-${tinyccCommit}.tar.gz`) {
    throw new Error(`Archived WebKit or tinycc commit differs from Bun ${tag}.`);
  }
}

async function writeRelease(version: string, release: Release): Promise<void> {
  const path = join(releases, `v${version}.json`);
  const tag = (await command("git", ["rev-parse", "--verify", "--quiet", `refs/tags/v${version}^{}`], repo, undefined, true))?.trim();
  const old = (tag === undefined || tag === release.commit) && await fileStat(path) ? await readRelease(path) : undefined;
  const same = old !== undefined && JSON.stringify(old) === JSON.stringify({ ...release, created: old.created });
  const decision = manifestDecision(release.commit, tag, old ? (same ? "same" : "different") : "missing");
  if (decision === "skip") {
    console.info(`Tag v${version} points at ${tag}, not HEAD ${release.commit}. Sources fetched and verified without writing a release manifest.`);
    return;
  }
  if (decision === "frozen") throw new Error(`Frozen release manifest differs: ${path}`);
  if (decision === "write") {
    const staging = await mkdtemp(join(releases, ".release-"));
    try {
      const temp = join(staging, "manifest.json");
      await Bun.write(temp, `${JSON.stringify(release, null, 2)}\n`);
      if (tag) {
        try {
          // eslint-disable-next-line security/detect-non-literal-fs-filename -- Both paths are under releases and the destination uses a validated version.
          await link(temp, path);
        } catch (error) {
          if (!hasCode(error, "EEXIST")) throw error;
          const concurrent = await readRelease(path);
          if (JSON.stringify(concurrent) !== JSON.stringify({ ...release, created: concurrent.created })) {
            throw new Error(`Frozen release manifest differs: ${path}`);
          }
        }
      } else {
        // eslint-disable-next-line security/detect-non-literal-fs-filename -- Publish the staged manifest within the releases directory.
        await rename(temp, path);
      }
    } finally {
      await rm(staging, { recursive: true, force: true });
    }
  }
  console.info(`Release manifest: ${path}`);
}

async function loadOffer() {
  const pins = await readPins();
  const runtime: unknown = await Bun.file(join(repo, "image/runtime-licenses.json")).json();
  return { pins, offer: await readSourceOffer(pins, runtime) };
}

async function fetchSources(version: string): Promise<void> {
  const { pins, offer } = await loadOffer();
  const text = await Bun.file(offerPath).text();
  if (renderOffer(text, offer, pins) !== text) throw new Error("Generated source offer is stale.");
  const commit = (await command("git", ["rev-parse", "--verify", "HEAD"], repo))?.trim();
  if (!commit || !commitPattern.test(commit)) throw new Error("Cannot determine release commit.");
  for (const directory of [blobs, releases]) {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Create the two fixed subdirectories in the operator's selected store.
    await mkdir(directory, { recursive: true });
  }
  const previous = await readReleases();
  const release: Release = { commit, created: new Date().toISOString(), contact: offer.contact, offer: text, components: {} };
  let totalBytes = 0;
  let newBytes = 0;
  let count = 0;
  for (const [key, { files }] of Object.entries(offer.components)) {
    const component: ReleaseComponent = {
      name: componentName(key), version: pin(pins, `${key}_VERSION`), licence: componentLicence(key, pins), files: [],
    };
    for (const source of files) {
      const result = source.kind === "git-archive" ? await buildGitArchive(source, previous) : await fetchFile(source);
      component.files.push(result.file);
      totalBytes += result.file.size;
      newBytes += result.newBytes;
      count++;
    }
    if (key === "BUN_MUSL") await checkBunArchive(component);
    else await checkAlpineArchive(key, component);
    Object.assign(release.components, { [key]: component });
  }
  await writeRelease(version, release);
  console.info(`Source archive fetch: ${Object.keys(release.components).length} components, ${count} files, ${totalBytes} total bytes, ${newBytes} newly downloaded bytes.`);
}

async function verifySources(): Promise<void> {
  const manifests = await readReleases();
  const checked = new Map<string, number>();
  for (const release of manifests) {
    for (const component of Object.values(release.components)) {
      for (const file of component.files) {
        const size = checked.get(file.sha256) ?? await verifyBlob(file);
        if (size !== file.size) throw new Error(`Inconsistent source blob size: ${file.sha256}`);
        checked.set(file.sha256, size);
      }
    }
  }
  console.info(`Source archive verify: ${checked.size} blobs across ${manifests.length} release manifests.`);
}

async function exportSources(version: string, directory: string): Promise<void> {
  const release = await readRelease(join(releases, `v${version}.json`));
  const target = resolve(directory, `menshen-v${version}-sources`);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Inspect only the version directory under the operator's export destination.
  if (await readdir(target).then((entries) => entries.length > 0, (error: unknown) => {
    if (hasCode(error, "ENOENT")) return false;
    throw error;
  })) throw new Error(`Export target is not empty: ${target}`);
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- The operator explicitly selected the parent directory for the export.
  await mkdir(dirname(target), { recursive: true });
  const staging = await mkdtemp(join(dirname(target), ".menshen-sources-"));
  const index = [`# Menshen v${version} source archive`, "", "| Component | Version | Licence | File | SHA-256 |", "| --- | --- | --- | --- | --- |"];
  try {
    for (const { name, version, licence, files } of Object.values(release.components)) {
      const path = join(staging, name);
      // eslint-disable-next-line security/detect-non-literal-fs-filename -- Component names were validated as single path segments.
      await mkdir(path);
      for (const file of files) {
        const destination = join(path, file.name);
        await copyFile(join(blobs, file.sha256), destination, constants.COPYFILE_EXCL);
        await verifyBlob(file, destination);
        index.push(`| ${name} | ${version} | ${licence} | \`${name}/${file.name}\` | \`${file.sha256}\` |`);
      }
    }
    await Bun.write(join(staging, "INDEX.md"), `${index.join("\n")}\n`);
    await Bun.write(join(staging, "SOURCE-OFFER.md"), release.offer);
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Publish the staged export under the operator's chosen directory.
    await rename(staging, target);
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
  console.info(`Source archive export: ${target}`);
}

function checkVersion(version: unknown): string {
  if (typeof version === "string" && version.length <= 127) {
    const separator = version.indexOf("-");
    const core = separator < 0 ? version : version.slice(0, separator);
    if (/^\d+\.\d+\.\d+$/.test(core)
        && (separator < 0 || version.slice(separator + 1).split(/[.-]/).every((part) => /^[A-Za-z0-9]+$/.test(part)))) {
      return version;
    }
  }
  throw new Error("Expected a version such as 0.2.8 or 0.0.0-n2.");
}

async function main(args: string[]): Promise<void> {
  const [mode, arg, last] = args;
  if (mode === "fetch" && (args.length === 1 || (args.length === 3 && arg === "--version"))) {
    const pkg: unknown = args.length === 1 ? await Bun.file(join(repo, "server/package.json")).json() : { version: last };
    await fetchSources(checkVersion(isRecord(pkg) ? pkg["version"] : undefined));
  } else if (mode === "verify" && args.length === 1) {
    await verifySources();
  } else if (mode === "export" && args.length === 3 && last) {
    await exportSources(checkVersion(arg), last);
  } else if (mode === "render-offer" && (args.length === 1 || (args.length === 2 && arg === "--check"))) {
    const { pins, offer } = await loadOffer();
    const text = await Bun.file(offerPath).text();
    const next = renderOffer(text, offer, pins);
    if (arg === "--check") {
      if (next !== text) throw new Error("Generated source offer is stale. Run bun scripts/source-archive.ts render-offer.");
      console.info("Source offer render is current.");
    } else if (next !== text) {
      await Bun.write(offerPath, next);
    }
  } else {
    throw new Error("Usage: source-archive.ts fetch [--version <version>] | verify | export <version> <dir> | render-offer [--check]");
  }
}

if (import.meta.main) {
  try {
    await main(Bun.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : String(error));
    process.exitCode = 1;
  }
}
