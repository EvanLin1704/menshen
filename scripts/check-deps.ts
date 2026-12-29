import { readdir, readFile, realpath } from "node:fs/promises";
import { join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

type JsonObject = Record<string, unknown>;

type PackageMetadata = {
  name?: string;
  version?: string;
  license?: unknown;
  licenses?: unknown;
};

type LicenceException = {
  name: string;
  version: string;
  reason: string;
};

const allowedLicences = new Set([
  "MIT",
  "Apache-2.0",
  "BSD-2-Clause",
  "BSD-3-Clause",
  "ISC",
  "0BSD",
  "Zlib",
  "Unlicense",
  "CC0-1.0",
  "BlueOak-1.0.0",
  "Python-2.0",
  "Unicode-DFS-2016",
  "Unicode-3.0",
  "CC-BY-4.0",
  "MIT-0",
]);

const root = resolve(fileURLToPath(new URL("..", import.meta.url)));
const rootManifest = await readJson(join(root, "package.json"));
const workspacePaths = readWorkspacePaths(rootManifest);
const workspaceManifests = await Promise.all(
  workspacePaths.map(async (workspacePath) => ({
    path: workspacePath,
    manifest: await readJson(join(root, workspacePath, "package.json")),
  })),
);
const workspaceNames = new Set(
  workspaceManifests
    .map(({ manifest }) => manifest.name)
    .filter((name): name is string => typeof name === "string"),
);

const productionDependencies = new Set<string>();
const uiDependencies = new Set<string>();
let failed = false;
for (const { path, manifest } of [{ path: ".", manifest: rootManifest }, ...workspaceManifests]) {
  const dependencies = asObject(manifest.dependencies);
  for (const [name, version] of Object.entries(dependencies)) {
    if (typeof version === "string" && version.startsWith("workspace:")) {
      continue;
    }
    if (path === "ui") {
      uiDependencies.add(name);
      if (!name.startsWith("@angular/") && name !== "rxjs" && name !== "tslib") {
        console.error(`UI dependency rejected: ${name}. Only @angular/*, rxjs, tslib and workspace links are allowed.`);
        failed = true;
      }
    } else {
      productionDependencies.add(name);
    }
  }
}

const sortedDependencies = [...productionDependencies].sort();
console.info(`Control-plane dependencies (${sortedDependencies.length}/10): ${sortedDependencies.join(", ") || "none"}`);
console.info(`UI dependencies (Angular-only allow-list; workspace links excluded): ${[...uiDependencies].sort().join(", ") || "none"}`);

if (sortedDependencies.length > 10) {
  console.error(`Dependency budget exceeded: ${sortedDependencies.length} production dependencies (maximum 10).`);
  failed = true;
}

const exceptions = await readExceptions(join(root, "scripts", "licence-exceptions.json"));
const inspectedPackages = new Set<string>();
const licenceSummary: string[] = [];

async function inspectPackage(packageDirectory: string): Promise<void> {
  let canonicalDirectory: string;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Canonicalizes a package directory discovered under this repository's node_modules.
    canonicalDirectory = await realpath(packageDirectory);
  } catch {
    return;
  }

  if (inspectedPackages.has(canonicalDirectory)) {
    return;
  }
  inspectedPackages.add(canonicalDirectory);

  const manifestPath = join(packageDirectory, "package.json");
  let metadata: PackageMetadata;
  try {
    metadata = await readJson(manifestPath);
  } catch {
    return;
  }

  const name = typeof metadata.name === "string" ? metadata.name : relative(root, packageDirectory);
  const version = typeof metadata.version === "string" ? metadata.version : "unknown";

  if (workspaceNames.has(name)) {
    return;
  }

  const licenceChoices = getLicenceChoices(metadata);
  const accepted = licenceChoices.some((licence) => isAllowedExpression(licence));
  if (accepted) {
    licenceSummary.push(`${name}@${version}: ${licenceChoices.join(" OR ")}`);
  } else {
    const exception = exceptions.find((candidate) =>
      candidate.name === name && candidate.version === version && candidate.reason.trim().length > 0,
    );
    if (exception !== undefined) {
      licenceSummary.push(`${name}@${version}: exception (${exception.reason})`);
    } else {
      const label = licenceChoices.length === 0 ? "missing or unknown" : licenceChoices.join(" OR ");
      console.error(`Licence violation: ${name}@${version} has ${label}.`);
      failed = true;
    }
  }

  await inspectNodeModules(join(packageDirectory, "node_modules"));
}

async function inspectNodeModules(nodeModulesDirectory: string): Promise<void> {
  let entries;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Walks only repository node_modules and nested package dependency directories.
    entries = await readdir(nodeModulesDirectory, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (entry.name === ".bin") {
      continue;
    }
    if (entry.name === ".bun") {
      await inspectBunStore(join(nodeModulesDirectory, entry.name));
      continue;
    }

    const entryPath = join(nodeModulesDirectory, entry.name);
    if (entry.name.startsWith("@")) {
      let scopedEntries;
      try {
        // eslint-disable-next-line security/detect-non-literal-fs-filename -- Scope path is joined from a node_modules directory entry, not external input.
        scopedEntries = await readdir(entryPath, { withFileTypes: true });
      } catch {
        continue;
      }
      for (const scopedEntry of scopedEntries) {
        await inspectPackage(join(entryPath, scopedEntry.name));
      }
    } else {
      await inspectPackage(entryPath);
    }
  }
}

async function inspectBunStore(storeDirectory: string): Promise<void> {
  let entries;
  try {
    // eslint-disable-next-line security/detect-non-literal-fs-filename -- Bun store path is discovered inside this repository's node_modules/.bun.
    entries = await readdir(storeDirectory, { withFileTypes: true });
  } catch {
    return;
  }

  for (const entry of entries) {
    if (entry.isDirectory()) {
      await inspectNodeModules(join(storeDirectory, entry.name, "node_modules"));
    }
  }
}

for (const nodeModulesPath of [join(root, "node_modules"), ...workspacePaths.map((path) => join(root, path, "node_modules"))]) {
  await inspectNodeModules(nodeModulesPath);
}

console.info(`Licence summary: ${licenceSummary.length} packages checked, ${failed ? "violations found" : "zero violations"}.`);
for (const line of licenceSummary.sort((left, right) => left.localeCompare(right))) {
  console.info(`  ${line}`);
}

if (failed) {
  process.exitCode = 1;
}

async function readJson(path: string): Promise<JsonObject> {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- Callers supply workspace manifests or package.json files found by the local dependency walk.
  return JSON.parse(await readFile(path, "utf8")) as JsonObject;
}

function asObject(value: unknown): JsonObject {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    return {};
  }
  return value as JsonObject;
}

function readWorkspacePaths(manifest: JsonObject): string[] {
  if (!Array.isArray(manifest.workspaces)) {
    return [];
  }
  return manifest.workspaces.filter((value): value is string => typeof value === "string");
}

async function readExceptions(path: string): Promise<LicenceException[]> {
  // eslint-disable-next-line security/detect-non-literal-fs-filename -- The sole caller supplies the fixed repository scripts/licence-exceptions.json path.
  const parsed: unknown = JSON.parse(await readFile(path, "utf8"));
  if (!Array.isArray(parsed)) {
    throw new Error("scripts/licence-exceptions.json must contain an array.");
  }
  return parsed.filter(isLicenceException);
}

function isLicenceException(value: unknown): value is LicenceException {
  if (value === null || typeof value !== "object") {
    return false;
  }
  const candidate = value as JsonObject;
  return typeof candidate.name === "string"
    && typeof candidate.version === "string"
    && typeof candidate.reason === "string";
}

function getLicenceChoices(metadata: PackageMetadata): string[] {
  if (typeof metadata.license === "string") {
    return [metadata.license];
  }

  if (!Array.isArray(metadata.licenses)) {
    return [];
  }

  return metadata.licenses.flatMap((value) => {
    if (typeof value === "string") {
      return [value];
    }
    if (value !== null && typeof value === "object") {
      const legacyLicence = value as JsonObject;
      return typeof legacyLicence.type === "string" ? [legacyLicence.type] : [];
    }
    return [];
  });
}

function isAllowedExpression(expression: string): boolean {
  const tokens = tokenize(expression);
  if (tokens === null || tokens.length === 0) {
    return false;
  }

  let cursor = 0;
  const parseAtom = (): boolean | null => {
    const atom = tokens.at(cursor);
    if (atom === undefined) {
      return null;
    }
    if (atom === "(") {
      cursor += 1;
      const nested = parseOr();
      if (nested === null || tokens.at(cursor) !== ")") {
        return null;
      }
      cursor += 1;
      return nested;
    }
    if (atom === ")" || atom === "AND" || atom === "OR") {
      return null;
    }
    cursor += 1;
    return allowedLicences.has(atom);
  };

  const parseAnd = (): boolean | null => {
    let result = parseAtom();
    if (result === null) {
      return null;
    }
    while (tokens.at(cursor) === "AND") {
      cursor += 1;
      const right = parseAtom();
      if (right === null) {
        return null;
      }
      result = result && right;
    }
    return result;
  };

  const parseOr = (): boolean | null => {
    let result = parseAnd();
    if (result === null) {
      return null;
    }
    while (tokens.at(cursor) === "OR") {
      cursor += 1;
      const right = parseAnd();
      if (right === null) {
        return null;
      }
      result = result || right;
    }
    return result;
  };

  const result = parseOr();
  return result === true && cursor === tokens.length;
}

function tokenize(expression: string): string[] | null {
  const tokens: string[] = [];
  const pattern = /\(|\)|[A-Za-z0-9][A-Za-z0-9.+:-]*/gy;
  let cursor = 0;
  while (cursor < expression.length) {
    if (/\s/.test(expression.charAt(cursor))) {
      cursor += 1;
      continue;
    }
    pattern.lastIndex = cursor;
    const match = pattern.exec(expression);
    if (match === null) {
      return null;
    }
    tokens.push(match[0]);
    cursor = pattern.lastIndex;
  }
  return tokens;
}
