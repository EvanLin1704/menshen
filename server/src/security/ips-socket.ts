import { createConnection } from "node:net";
import { isAbsolute } from "node:path";
import { z } from "@npc/shared";

const count = z.number().int().min(0).max(Number.MAX_SAFE_INTEGER);
const Version = z.string().min(1).max(100).regex(/^[\x20-\x7e]+(?![\s\S])/);
const ReloadTimestamp = z.string().max(64).transform((value) => value.replace(/([+-]\d{2})(\d{2})$/, "$1:$2"))
  .pipe(z.iso.datetime({ offset: true }));
const ReloadTime = z.array(z.object({ id: count, last_reload: ReloadTimestamp })).min(1).max(100);
const Stats = z.array(z.object({ id: count, rules_loaded: count, rules_failed: count, rules_skipped: count })).min(1).max(100);
const Capture = z.object({ pkts: count, drop: count, "invalid-checksums": count, bypassed: count });
const Reply = z.strictObject({ return: z.enum(["OK", "NOK"]), message: z.unknown().optional() });
export class IpsSocketAbsentError extends Error {
  constructor() { super("IPS not running"); }
}
interface Step { request: object; schema: z.ZodType }
const step = (command: string, schema: z.ZodType): Step => ({ request: { command }, schema });

export function createIpsSocket(path: string) {
  z.string().max(107).refine((value) => isAbsolute(value) && !/[\0\\]/.test(value) && !value.split("/").includes("..")).parse(path);
  const exchange = (steps: Step[], signal?: AbortSignal, timeoutMs = 3000): Promise<unknown[]> => new Promise((resolve, reject) => {
    if (signal?.aborted) { reject(new Error("IPS command cancelled")); return; }
    const socket = createConnection({ path });
    const all = [{ request: { version: "0.2" }, schema: z.undefined() }, ...steps];
    const values: unknown[] = [];
    let buffer = Buffer.alloc(0), index = 0, total = 0, settled = false, connected = false;
    const finish = (error?: Error) => {
      if (settled) return;
      settled = true; clearTimeout(timer); signal?.removeEventListener("abort", abort); socket.destroy();
      if (error) reject(error); else resolve(values);
    };
    const abort = () => finish(new Error("IPS command cancelled"));
    const timer = setTimeout(() => finish(new Error("IPS command timed out")), timeoutMs);
    signal?.addEventListener("abort", abort, { once: true });
    socket.on("connect", () => { connected = true; socket.write(JSON.stringify(all[0]!.request) + "\n"); });
    socket.on("error", (error) => finish(!connected && "code" in error && error.code === "ENOENT" ?
      new IpsSocketAbsentError() : new Error("IPS socket unavailable")));
    socket.on("close", () => finish(new Error("IPS socket closed before reply")));
    socket.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (buffer.length + chunk.length > 65536 || total > 256 * 1024) { finish(new Error("IPS reply exceeds limit")); return; }
      buffer = Buffer.concat([buffer, chunk]);
      const end = buffer.indexOf(10);
      if (end === -1) return;
      try {
        if (end !== buffer.length - 1) throw new Error("Unexpected IPS reply");
        const reply = Reply.parse(JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, end))) as unknown);
        if (reply.return !== "OK") throw new Error("IPS command rejected");
        const value: unknown = all.at(index)!.schema.parse(reply.message);
        if (index > 0) values.push(value);
        buffer = Buffer.alloc(0); index++;
        if (index === all.length) finish();
        else socket.write(JSON.stringify(all.at(index)!.request) + "\n");
      } catch { finish(new Error("IPS returned invalid data or rejected command")); }
    });
  });
  return {
    async status(signal?: AbortSignal) {
      const values = await exchange([step("version", Version), step("uptime", count), step("ruleset-stats", Stats),
        step("ruleset-reload-time", ReloadTime), { request: { command: "iface-stat", arguments: { iface: "eth0" } }, schema: Capture }], signal);
      const stats = Stats.parse(values[2]), times = ReloadTime.parse(values[3]), capture = Capture.parse(values[4]);
      return { version: Version.parse(values[0]), uptimeSeconds: count.parse(values[1]),
        rules: { loaded: count.parse(stats.reduce((sum, row) => sum + row.rules_loaded, 0)),
          failed: count.parse(stats.reduce((sum, row) => sum + row.rules_failed, 0)),
          updatedAt: new Date(Math.max(...times.map((row) => Date.parse(row.last_reload)))).toISOString() },
        capture: { packets: capture.pkts, drops: capture.drop } };
    },
    async reload(signal?: AbortSignal, allowEmpty = false) {
      const values = await exchange([step("ruleset-reload-time", ReloadTime), step("reload-rules", z.literal("done")),
        step("ruleset-stats", Stats), step("ruleset-reload-time", ReloadTime)], signal, 90000);
      const before = ReloadTime.parse(values[0]), stats = Stats.parse(values[2]), after = ReloadTime.parse(values[3]);
      if (stats.some((row) => row.rules_failed !== 0) || (!allowEmpty && stats.every((row) => row.rules_loaded === 0)) ||
        after.some((row) => {
          const old = before.find((item) => item.id === row.id);
          return !old || old.last_reload === row.last_reload || Date.parse(old.last_reload) > Date.parse(row.last_reload);
        }) || after.length !== before.length) throw new Error("IPS reload did not activate a clean ruleset");
      return { count: count.parse(stats.reduce((sum, row) => sum + row.rules_loaded, 0)),
        updatedAt: new Date(Math.max(...after.map((row) => Date.parse(row.last_reload)))).toISOString() };
    },
  };
}
export type IpsSocket = ReturnType<typeof createIpsSocket>;
