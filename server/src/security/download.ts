import { randomUUID } from "node:crypto";
import { dirname } from "node:path";
import type { FileSystem } from "../adapters/fs";
import type { Fetch } from "./common";

export async function readBounded(stream: ReadableStream<Uint8Array> | null, limit: number, signal: AbortSignal): Promise<Buffer> {
  if (!stream) throw new Error("Download body missing");
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  const abort = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", abort, { once: true });
  try {
    signal.throwIfAborted();
    for (;;) {
      const chunk = await reader.read();
      signal.throwIfAborted();
      if (chunk.done) return Buffer.concat(chunks);
      size += chunk.value.byteLength;
      if (size > limit) throw new Error("Download exceeds size limit");
      chunks.push(chunk.value);
    }
  } finally {
    signal.removeEventListener("abort", abort);
    await reader.cancel().catch(() => {}); reader.releaseLock();
  }
}
export async function download(fetcher: Fetch, url: string, limit: number, signal: AbortSignal): Promise<Buffer | null> {
  const response = await fetcher(url, { signal, redirect: "error" });
  if (response.status === 404) { await response.body?.cancel(); return null; }
  if (!response.ok || Number(response.headers.get("content-length")) > limit) {
    await response.body?.cancel(); throw new Error("Download failed or exceeds size limit");
  }
  return readBounded(response.body, limit, signal);
}
export function atomicFile(files: FileSystem, path: string, content: Uint8Array): void {
  files.mkdir(dirname(path));
  const temporary = `${path}.${randomUUID()}.tmp`;
  try {
    files.writeFile(temporary, content, true);
    files.rename(temporary, path);
  } finally { files.remove(temporary); }
}
