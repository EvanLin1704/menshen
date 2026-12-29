import { request as httpRequest } from "node:http";
import { request as httpsRequest } from "node:https";
import { createConnection } from "node:net";
import type { HealthError } from "@npc/shared";

export const HEALTH_TIMEOUT_MS = 10_000, HEALTH_HOLD_MS = 1000;
export type HealthTarget =
  | { kind: "proxy"; id: number; name: string; scheme: "http" | "https"; address: string; port: number; path: string; hostHeader: string | null; serverName: string | null }
  | { kind: "stream"; id: number; name: string; address: string; port: number };
export interface HealthResult { error: HealthError | null; httpStatus: number | null }
export type HealthProbe = (target: HealthTarget, signal: AbortSignal) => Promise<HealthResult>;

const reasons: ReadonlyMap<string, HealthError> = new Map<string, HealthError>([
  ["ECONNREFUSED", "refused"], ["ETIMEDOUT", "timeout"], ["ENOTFOUND", "name_not_found"], ["EAI_AGAIN", "name_not_found"], ["EAI_NONAME", "name_not_found"],
  ["ENODATA", "name_not_found"], ["ESERVFAIL", "name_not_found"], ["ENETUNREACH", "unreachable"], ["EHOSTUNREACH", "unreachable"], ["EHOSTDOWN", "unreachable"],
  ["ECONNRESET", "closed"], ["EPIPE", "closed"], ["EPROTO", "tls"],
]);
export function healthError(error: unknown): HealthError {
  if (!(error instanceof Error)) return "other";
  const code = "code" in error && typeof error.code === "string" ? error.code : "";
  return reasons.get(code) ?? (/SSL|TLS|CERT/.test(code) ? "tls" : "other");
}

function checkHttp(target: Extract<HealthTarget, { kind: "proxy" }>, signal: AbortSignal, timeoutMs: number): Promise<HealthResult> {
  return new Promise((resolve) => {
    const request = (target.scheme === "https" ? httpsRequest : httpRequest)({
      host: target.address, port: target.port, path: target.path, method: "GET", agent: false, rejectUnauthorized: false, servername: target.serverName ?? "",
      headers: { "User-Agent": "Menshen-HealthCheck", Accept: "*/*", ...(target.hostHeader === null ? {} : { Host: target.hostHeader }) },
    });
    const finish = (error: HealthError | null, httpStatus: number | null = null) => {
      clearTimeout(timer); signal.removeEventListener("abort", abort); resolve({ error, httpStatus }); request.destroy();
    };
    const timer = setTimeout(() => finish("timeout"), timeoutMs), abort = () => finish("other");
    signal.addEventListener("abort", abort, { once: true });
    request.on("response", (response) => {
      response.on("error", () => {});
      const status = response.statusCode ?? 0;
      if (status < 100 || status > 999) finish("other"); else finish(status >= 500 ? "http_status" : null, status);
    });
    request.on("error", (error) => finish(healthError(error)));
    request.on("close", () => finish("closed"));
    if (signal.aborted) abort(); else request.end();
  });
}

function checkTcp(target: Extract<HealthTarget, { kind: "stream" }>, signal: AbortSignal, timeoutMs: number, holdMs: number): Promise<HealthResult> {
  return new Promise((resolve) => {
    const socket = createConnection({ host: target.address, port: target.port });
    let timer = setTimeout(() => finish("timeout"), timeoutMs);
    const finish = (error: HealthError | null) => {
      clearTimeout(timer); signal.removeEventListener("abort", abort); socket.destroy(); resolve({ error, httpStatus: null });
    };
    const abort = () => finish("other");
    signal.addEventListener("abort", abort, { once: true });
    socket.on("connect", () => { clearTimeout(timer); timer = setTimeout(() => finish(null), holdMs); });
    socket.on("data", () => finish(null));
    socket.on("error", (error) => finish(healthError(error)));
    socket.on("end", () => finish("closed"));
    socket.on("close", () => finish("closed"));
    if (signal.aborted) abort();
  });
}

export function createHealthProbe(options: { timeoutMs?: number; holdMs?: number } = {}): HealthProbe {
  const timeoutMs = options.timeoutMs ?? HEALTH_TIMEOUT_MS;
  return (target, signal) => target.kind === "proxy" ? checkHttp(target, signal, timeoutMs) : checkTcp(target, signal, timeoutMs, options.holdMs ?? HEALTH_HOLD_MS);
}
