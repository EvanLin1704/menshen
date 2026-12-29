import { alpineBranch, isRecord, offerPath, pin, readPins, readSourceOffer, renderOffer, sha256Pattern } from "./source-offer";

const pins = await readPins();
const noticesText = await Bun.file(new URL("../image/THIRD_PARTY.md", import.meta.url)).text();

function requiredPin(key: string): string {
  return pin(pins, key);
}

const components = [
  ...requiredPin("COMPONENTS").split(/\s+/),
  ...requiredPin("RUNTIME_APKS").split(/\s+/),
];
if (new Set(components).size !== components.length) throw new Error("Duplicate component in pin lists.");
for (const key of pins.keys()) {
  if (key.endsWith("_VERSION") && !components.includes(key.slice(0, -"_VERSION".length))) {
    throw new Error(`Unlisted component version: ${key}`);
  }
}

const rows = noticesText.split(/\r?\n/)
  .filter((line) => line.startsWith("|"))
  .map((line) => line.split("|").slice(1, -1).map((cell) => cell.trim()));
let failed = false;
for (const key of components) {
  const name = key.toLowerCase().replaceAll("_", "-");
  const version = requiredPin(`${key}_VERSION`);
  const licence = requiredPin(`${key}_LICENCE`);
  if (!rows.some((row) => row.at(0) === name && row.at(1) === version && row.at(2) === licence)) {
    console.error(`Missing or stale notice: ${name} | ${version} | ${licence}`);
    failed = true;
  }
}
if (failed) {
  process.exitCode = 1;
} else {
  console.info(`Third-party notices: all ${components.length} components match image/versions.env.`);
}

const exceptions: unknown = await Bun.file(new URL("./licence-exceptions.json", import.meta.url)).json();
const closure = requiredPin("SURICATA_RUNTIME_APKS").split(/\s+/);
if (!Array.isArray(exceptions) || !exceptions.some((entry: unknown) => {
  if (entry === null || typeof entry !== "object") return false;
  const item = entry as Record<string, unknown>;
  return item["name"] === "suricata-runtime" && item["scope"] === "image"
    && item["approvedBy"] === "owner" && item["approvedOn"] === "2026-11-11"
    && item["componentsPin"] === "SURICATA_RUNTIME_APKS";
})) throw new Error("Missing scoped Suricata runtime approval (owner, 2026-11-11).");
const manifest: unknown = await Bun.file(new URL("../image/suricata-licenses.json", import.meta.url)).json();
if (manifest === null || typeof manifest !== "object" || Array.isArray(manifest)) {
  throw new Error("Invalid Suricata licence manifest.");
}
const entries = new Map(Object.entries(manifest));
for (const key of closure) {
  if (!components.includes(key)) throw new Error(`Unlisted Suricata runtime component: ${key}`);
  for (const suffix of ["SOURCE_URL", "APORTS_URL"]) {
    const url = requiredPin(`${key}_${suffix}`);
    if (!url.startsWith("https://") || !noticesText.includes(`](${url})`)) {
      throw new Error(`Missing Suricata source attribution: ${key}_${suffix}`);
    }
  }
  if (["MUSL", "LIBGCC", "LIBSTDCXX"].includes(key)) continue;
  if (!/^[0-9a-f]{64}$/.test(requiredPin(`${key}_SOURCE_SHA256`))) {
    throw new Error(`Invalid source hash: ${key}`);
  }
  const files: unknown = entries.get(key);
  if (files === null || typeof files !== "object" || Array.isArray(files) || Object.keys(files).length === 0) {
    throw new Error(`Missing Suricata licence texts: ${key}`);
  }
  for (const [path, digest] of Object.entries(files)) {
    if (!/^[a-zA-Z0-9_.+-]+\/[a-zA-Z0-9_.+-]+$/.test(path) || typeof digest !== "string") {
      throw new Error(`Invalid licence manifest entry: ${path}`);
    }
    const bytes = await Bun.file(new URL(`../image/licenses/suricata/${path}`, import.meta.url)).arrayBuffer();
    if (new Bun.CryptoHasher("sha256").update(bytes).digest("hex") !== digest) {
      throw new Error(`Stale Suricata licence text: ${path}`);
    }
  }
  entries.delete(key);
}
if (entries.size > 0) throw new Error("Unexpected Suricata licence manifest components.");
console.info(`Suricata: ${closure.length} runtime components have source links and licence coverage.`);

const runtimeManifest: unknown = await Bun.file(new URL("../image/runtime-licenses.json", import.meta.url)).json();
if (!isRecord(runtimeManifest)) throw new Error("Invalid runtime licence manifest.");
const runtimeSources = new Map<string, Map<string, string>>();
const runtimeFiles = new Set<string>();
for (const [key, files] of Object.entries(runtimeManifest)) {
  if (!components.includes(key)) throw new Error(`Unlisted runtime licence component: ${key}`);
  if (!isRecord(files) || Object.keys(files).length === 0) throw new Error(`Missing runtime licence texts: ${key}`);
  const sources = new Map<string, string>();
  runtimeSources.set(key, sources);
  for (const [path, entry] of Object.entries(files)) {
    if (!/^[a-zA-Z0-9_.+-]+\/[a-zA-Z0-9_.+-]+$/.test(path) || path.split("/").some((part) => part === "." || part === "..") || !isRecord(entry)) {
      throw new Error(`Invalid runtime licence manifest entry: ${key}/${path}`);
    }
    const { url, member, sha256 } = entry;
    if (typeof url !== "string" || !url.startsWith("https://") || !URL.canParse(url)) {
      throw new Error(`Invalid runtime licence URL: ${key}/${path}`);
    }
    if (member !== undefined && (typeof member !== "string" || member.trim() === "")) {
      throw new Error(`Invalid runtime licence archive member: ${key}/${path}`);
    }
    if (typeof sha256 !== "string" || !/^[0-9a-f]{64}$/.test(sha256)) {
      throw new Error(`Invalid runtime licence hash: ${key}/${path}`);
    }
    const bytes = await Bun.file(new URL(`../image/licenses/runtime/${path}`, import.meta.url)).arrayBuffer();
    if (new Bun.CryptoHasher("sha256").update(bytes).digest("hex") !== sha256) {
      throw new Error(`Stale runtime licence text: ${path}`);
    }
    sources.set(path, url);
    runtimeFiles.add(path);
  }
}
for (const key of ["BUN_MUSL", "BUN_MUSL_ARM64", "TINI_AMD64", "TINI_ARM64", "MUSL", "LIBGCC", "LIBSTDCXX", "CA_CERTIFICATES"]) {
  if (!runtimeSources.has(key)) throw new Error(`Missing runtime licence component: ${key}`);
}

function runtimeSource(key: string, path: string): string {
  const url = runtimeSources.get(key)?.get(path);
  if (url === undefined) throw new Error(`Missing runtime licence source: ${key}/${path}`);
  return url;
}

for (const [primary, secondary, path, tagPrefix] of [
  ["BUN_MUSL", "BUN_MUSL_ARM64", "bun/LICENSE.md", "bun-v"],
  ["TINI_AMD64", "TINI_ARM64", "tini/LICENSE", ""],
] as const) {
  const version = requiredPin(`${primary}_VERSION`);
  if (version !== requiredPin(`${secondary}_VERSION`)) {
    throw new Error(`Runtime licence versions differ: ${primary} and ${secondary}`);
  }
  for (const key of [primary, secondary]) {
    if (!runtimeSource(key, path).includes(`/${tagPrefix}${version}/`)) {
      throw new Error(`Stale runtime licence source: ${key}/${path}`);
    }
  }
}
for (const [key, arch] of [["TINI_AMD64", "x86_64"], ["TINI_ARM64", "aarch64"]] as const) {
  const version = requiredPin(`${key}_VERSION`).replace(/^v/, "");
  const url = requiredPin(`${key}_URL`);
  const prefix = `https://dl-cdn.alpinelinux.org/alpine/${alpineBranch(pins)}/community/${arch}/tini-static-${version}`;
  if (!url.startsWith(prefix) || !/^-r\d+\.apk$/.test(url.slice(prefix.length))
      || !sha256Pattern.test(requiredPin(`${key}_SHA256`))) {
    throw new Error(`Invalid Alpine tini APK pin: ${key}`);
  }
}
if (runtimeSource("MUSL", "musl/COPYRIGHT") !== requiredPin("MUSL_SOURCE_URL")) {
  throw new Error("Stale runtime licence source: MUSL/musl/COPYRIGHT");
}
const gccVersion = requiredPin("LIBGCC_VERSION").replace(/-r\d+$/, "");
if (gccVersion !== requiredPin("LIBSTDCXX_VERSION").replace(/-r\d+$/, "")) {
  throw new Error("Runtime licence versions differ: LIBGCC and LIBSTDCXX");
}
for (const key of ["LIBGCC", "LIBSTDCXX"]) {
  for (const path of ["gcc/COPYING3", "gcc/COPYING.RUNTIME"]) {
    const url = runtimeSource(key, path);
    if (!url.endsWith(`/gcc-${gccVersion}`) && !url.includes(`/gcc-${gccVersion}/`)) {
      throw new Error(`Stale runtime licence source: ${key}/${path}`);
    }
  }
}
console.info(`Runtime licences: ${runtimeFiles.size} texts verified for ${runtimeSources.size} pinned components.`);

const offer = await readSourceOffer(pins, runtimeManifest);
const offerText = await Bun.file(offerPath).text();
if (renderOffer(offerText, offer, pins) !== offerText) {
  throw new Error("Generated source offer is stale. Run bun scripts/source-archive.ts render-offer.");
}
const releaseReadme = await Bun.file(new URL("../release/README.md", import.meta.url)).text();
if (!releaseReadme.includes(offer.contact) || !releaseReadme.includes("SOURCE-OFFER.md")) {
  throw new Error("Missing or stale source offer in release README.");
}
const sourceFiles = Object.values(offer.components).flatMap(({ files }) => files);
console.info(`Source offer: ${Object.keys(offer.components).length} components, ${sourceFiles.length} source files and release notice verified offline.`);
