import { join, resolve } from "node:path";
import type { FileSystem } from "../../adapters/fs";
import { createFileSystem } from "../../adapters/fs";
import { run } from "../../adapters/spawn";
import { sha256 } from "../reconciler";

export async function prepareHttpd(files: FileSystem, directory: string): Promise<string> {
  files.mkdir(directory);
  const archive = files.resolve(join(directory, "busybox-extras.apk"), "write");
  const download = await run(["/usr/bin/curl", "-fsSL", "--max-time", "30", "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/busybox-extras-1.37.0-r35.apk", "-o", archive], { env: {}, timeoutMs: 35000 });
  if (download.exitCode !== 0) throw new Error(`httpd fixture download failed: ${download.stderr}`);
  const expected = "3f2c6ed379e58ea4399b8de0551bc316eb0f29c89b3c6012d65b30e2cbd81638";
  if (sha256(files.readFile(archive)) !== expected) throw new Error("httpd fixture checksum mismatch");
  const extracted = await run(["/usr/bin/tar", "-xzf", archive, "-C", files.resolve(directory, "write"), "bin/busybox-extras"], { env: { PATH: "/usr/bin:/bin" }, timeoutMs: 5000 });
  if (extracted.exitCode !== 0) throw new Error(`httpd fixture extraction failed: ${extracted.stderr}`);
  return files.resolve(join(directory, "bin/busybox-extras"));
}
if (import.meta.main) {
  const directory = resolve(process.argv[2] ?? "/tmp/npc-t12-httpd");
  console.log(await prepareHttpd(createFileSystem({ writable: [directory], readOnlyFiles: [] }), directory));
}
