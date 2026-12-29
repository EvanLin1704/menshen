import { lookup } from "node:dns/promises";
import { BlockList, isIP } from "node:net";
import { checkServerIdentity } from "node:tls";
import { isManifestUrl, z } from "@npc/shared";
import type { Fetch } from "../security/common";

export type SourceErrorKind = "http" | "timeout" | "network" | "validation" | "cancelled";
export class SourceError extends Error {
  readonly status?: number;
  readonly retryAfterMs?: number;
  readonly rateLimited?: boolean;
  constructor(readonly kind: SourceErrorKind, details: { status?: number; retryAfterMs?: number; rateLimited?: boolean } = {}) {
    super(`Source ${kind} failure`);
    this.name = "SourceError";
    if (details.status !== undefined) this.status = details.status;
    if (details.retryAfterMs !== undefined) this.retryAfterMs = details.retryAfterMs;
    if (details.rateLimited !== undefined) this.rateLimited = details.rateLimited;
  }
}
function httpError(response: Response, now: number): SourceError {
  const retry = response.headers.get("retry-after"), reset = response.headers.get("x-ratelimit-reset");
  const rateLimited = [403, 429].includes(response.status) && (response.headers.get("x-ratelimit-remaining") === "0" || retry !== null);
  if (!rateLimited) return new SourceError("http", { status: response.status });
  const seconds = retry !== null && /^\d+$/.test(retry.trim()) ? Number(retry) * 1000 : NaN;
  const date = retry === null ? NaN : Date.parse(retry) - now;
  const epoch = reset !== null && /^\d+$/.test(reset) ? Number(reset) * 1000 - now : NaN;
  const delay = Number.isFinite(seconds) ? seconds : Number.isFinite(date) ? date : Number.isFinite(epoch) ? epoch : 60000;
  return new SourceError("http", { status: response.status, rateLimited: true, retryAfterMs: Math.max(60000, Math.min(3600000, delay)) });
}
async function readSource(stream: ReadableStream<Uint8Array> | null, limit: number, signal: AbortSignal): Promise<Buffer> {
  if (!stream) throw new SourceError("validation");
  const reader = stream.getReader(), chunks: Uint8Array[] = [];
  let size = 0;
  const abort = () => { void reader.cancel().catch(() => {}); };
  signal.addEventListener("abort", abort, { once: true });
  try {
    for (;;) {
      signal.throwIfAborted();
      const chunk = await cancellable(reader.read().catch(() => { throw new SourceError("network"); }), signal);
      signal.throwIfAborted();
      if (chunk.done) return Buffer.concat(chunks);
      size += chunk.value.byteLength;
      if (size > limit) throw new SourceError("validation");
      chunks.push(chunk.value);
    }
  } finally {
    signal.removeEventListener("abort", abort);
    void reader.cancel().catch(() => {});
  }
}

const blocked4 = new BlockList(), blocked6 = new BlockList();
for (const [address, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4]] as const) blocked4.addSubnet(address, bits, "ipv4");
for (const [address, bits] of [["::", 96], ["::ffff:0:0", 96], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64],
  ["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["ff00::", 8]] as const) blocked6.addSubnet(address, bits, "ipv6");
export const publicAddress = (address: string) => isIP(address) === 4 ? !blocked4.check(address, "ipv4") : isIP(address) === 6 &&
  /^[23][0-9a-f]{3}:/i.test(address) && !blocked6.check(address, "ipv6");
export type Resolver = (host: string) => Promise<{ address: string; family: number }[]>;
export function cancellable<T>(work: Promise<T>, signal: AbortSignal): Promise<T> {
  return new Promise((resolve, reject) => {
    const abort = () => { signal.removeEventListener("abort", abort); reject(new SourceError("cancelled")); };
    signal.addEventListener("abort", abort, { once: true });
    if (signal.aborted) abort();
    void work.then((value) => { signal.removeEventListener("abort", abort); resolve(value); }, (error: unknown) => { signal.removeEventListener("abort", abort); reject(error instanceof Error ? error : new Error("Source operation failed")); });
  });
}
export interface Reply { bytes: Buffer | null; etag: string | null; lastModified: string | null }
export interface RequestOptions { url: string; format: "json" | "html" | "osv" | "text" | "head" | "archive"; signal: AbortSignal;
  limitBytes?: number;
  etag?: string | null; lastModified?: string | null; headers?: Record<string, string>; body?: string; manifest?: boolean }
export function createRequester(fetcher: Fetch, resolver: Resolver = (host) => lookup(host, { all: true }),
  options: { timeoutMs?: number; now?: () => number } = {}) {
  const timeoutMs = options.timeoutMs ?? 30000, now = options.now ?? Date.now;
  return async (options: RequestOptions): Promise<Reply> => {
    const signal = AbortSignal.any([options.signal, AbortSignal.timeout(timeoutMs)]);
    let response: Response | undefined;
    try {
      signal.throwIfAborted();
      const target = new URL(options.url);
      if (target.protocol !== "https:" || target.username || target.password || target.hash) throw new Error("Invalid source URL");
      const headers = new Headers({ Accept: options.format === "archive" ? "application/octet-stream" : options.format === "html" ? "text/html" : ["text", "head"].includes(options.format) ? "text/plain" : "application/json", ...options.headers });
      if (options.etag) headers.set("If-None-Match", options.etag);
      if (options.lastModified) headers.set("If-Modified-Since", options.lastModified);
      if (options.body) headers.set("Content-Type", "application/json");
      let init: RequestInit & { tls?: Bun.TLSOptions & { checkServerIdentity?: typeof checkServerIdentity }; proxy?: false; keepalive?: boolean } = {
        headers, redirect: "error", signal, method: options.format === "head" ? "HEAD" : options.body ? "POST" : "GET", ...(options.body ? { body: options.body } : {}) };
      if (options.manifest) {
        if (!isManifestUrl(options.url)) throw new Error("Invalid manifest URL");
        const answers = z.array(z.object({ address: z.string(), family: z.number() })).min(1).max(32).parse(await cancellable(
          Promise.resolve().then(() => resolver(target.hostname)).catch(() => { throw new SourceError("network"); }), signal));
        if (answers.some((answer) => !publicAddress(answer.address))) throw new Error("Manifest DNS is not public");
        const address = answers[0]?.address; if (!address) throw new Error("Manifest DNS has no answers");
        const hostname = target.hostname;
        headers.set("Host", target.host);
        target.hostname = isIP(address) === 6 ? `[${address}]` : address;
        init = { ...init, proxy: false, keepalive: false, tls: { serverName: hostname, rejectUnauthorized: true,
          checkServerIdentity: (_name, cert) => checkServerIdentity(hostname, cert) } };
      }
      signal.throwIfAborted();
      response = await cancellable(Promise.resolve().then(() => fetcher(target.href, init)).then((response) => {
        if (signal.aborted) void response.body?.cancel().catch(() => {}); return response;
      }).catch(() => { throw new SourceError("network"); }), signal);
      if (signal.aborted) { void response.body?.cancel(); signal.throwIfAborted(); }
      const conditional = response.status === 304 && !options.body && (options.etag || options.lastModified);
      if (!response.ok && !conditional) { void response.body?.cancel(); throw httpError(response, now()); }
      const etag = z.string().max(200).nullable().parse(response.headers.get("etag"));
      const lastModified = z.string().max(64).nullable().parse(response.headers.get("last-modified"));
      if (conditional) {
        void response.body?.cancel(); return { bytes: null, etag: etag ?? options.etag ?? null, lastModified: lastModified ?? options.lastModified ?? null };
      }
      const limit = options.limitBytes ?? (options.format === "osv" ? 4 * 1024 * 1024 : options.format === "html" ? 1024 * 1024 : options.format === "text" ? 65536 : 2 * 1024 * 1024);
      if (options.format !== "head" && Number(response.headers.get("content-length")) > limit) {
        void response.body?.cancel(); throw new SourceError("validation");
      }
      if (options.format === "head") { void response.body?.cancel(); return { bytes: Buffer.from(JSON.stringify({ lastModified })), etag, lastModified }; }
      const bytes = await readSource(response.body, limit, signal);
      if (options.format === "json" || options.format === "osv") JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
      return { bytes, etag, lastModified };
    } catch (error) {
      void response?.body?.cancel().catch(() => {});
      if (options.signal.aborted) throw new SourceError("cancelled");
      if (signal.aborted) throw new SourceError("timeout");
      throw error instanceof SourceError ? error : new SourceError("validation");
    }
  };
}
export type Requester = ReturnType<typeof createRequester>;
