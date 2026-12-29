import { existsSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

interface Manifest { name?: string; version?: string; license?: string | { type?: string }; licenses?: { type?: string }[]; dependencies?: Record<string, string>; optionalDependencies?: Record<string, string> }
const root = resolve(import.meta.dir, "..");
const [, , output, licenceDirectory] = process.argv;
if (!output) throw new Error("usage: npm-inventory.ts <output.json> [licence-directory]");
// eslint-disable-next-line security/detect-non-literal-fs-filename -- Paths are built from the repository root and package names read from installed manifests; this build-time script never takes user input.
const read = (path: string): Manifest => JSON.parse(readFileSync(path, "utf8")) as Manifest;

function locate(name: string, from: string): string | null {
  let dir = from;
  for (;;) {
    const candidate = join(dir, "node_modules", name, "package.json");
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Paths are built from the repository root and package names read from installed manifests; this build-time script never takes user input.
    if (existsSync(candidate)) return realpathSync(candidate);
    const parent = dirname(dir);
    if (parent === dir || !parent.startsWith(root)) return null;
    dir = parent;
  }
}
function licence(manifest: Manifest): string {
  if (typeof manifest.license === "string") return manifest.license;
  if (manifest.license?.type) return manifest.license.type;
  return manifest.licenses?.map((item) => item.type).filter(Boolean).join(" OR ") || "UNKNOWN";
}
interface InventoryEntry { name: string; version: string; purl: string; licence: string }
const seen = new Map<string, { item: InventoryEntry; directory: string }>();
const visiting = new Set<string>();
function visit(name: string, from: string, chain: string[]): void {
  const path = locate(name, from);
  if (!path) throw new Error(`Cannot locate installed package ${name} (needed by ${chain.join(" > ") || "server"})`);
  const manifest = read(path); const version = manifest.version ?? "0.0.0"; const key = `${name}@${version}`;
  if (seen.has(key) || visiting.has(key)) return;
  const workspace = !path.includes("/node_modules/");
  if (!workspace) {
    seen.set(key, {
      item: { name, version, purl: `pkg:npm/${name.startsWith("@") ? "%40" + name.slice(1) : name}@${version}`, licence: licence(manifest) },
      directory: dirname(path),
    });
  }
  visiting.add(key);
  for (const dependency of Object.keys({ ...manifest.dependencies, ...manifest.optionalDependencies })) visit(dependency, dirname(path), [...chain, key]);
  visiting.delete(key);
}
const server = read(join(root, "server", "package.json"));
for (const name of Object.keys(server.dependencies ?? {})) visit(name, join(root, "server"), []);
const packages = [...seen.values()].sort(({ item: left }, { item: right }) =>
  left.name.localeCompare(right.name) || left.version.localeCompare(right.version));
if (licenceDirectory !== undefined) {
  const rootFiles = new Bun.Glob("*");
  for (const { item: { name, version }, directory } of packages) {
    const files = [...rootFiles.scanSync({ cwd: directory, onlyFiles: true })]
      .filter((file) => /^(licence|license|copying|notice)/i.test(file));
    const key = `${name}@${version}`;
    if (files.length === 0) throw new Error(`Missing npm licence file: ${key}`);
    for (const file of files) {
      await Bun.write(join(licenceDirectory, key, file), Bun.file(join(directory, file)));
    }
  }
}
const items = packages.map(({ item }) => item);
// eslint-disable-next-line security/detect-non-literal-fs-filename -- Paths are built from the repository root and package names read from installed manifests; this build-time script never takes user input.
writeFileSync(output, JSON.stringify(items, null, 2) + "\n");
console.log(`npm inventory: ${items.length} packages → ${output}`);
