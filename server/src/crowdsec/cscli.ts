import { join } from "node:path";
import { AllowlistName, Cidr, DecisionCreateSchema, IdSchema, IpAddress, SecurityNote, z } from "@npc/shared";
import type { DecisionCreate } from "@npc/shared";
import type { Config } from "../paths";
import { BouncerKey } from "./context";
import type { CancellableProcesses } from "./process";
import { countRawAlerts, parseRawAlerts } from "./alerts-csv";
import { parseRawDecisions } from "./decisions-csv";

const text = z.string().max(65536);
const date = z.string().max(100);
export const CliDecisionSchema = z.object({ id: IdSchema, value: Cidr, type: z.string().max(100),
  origin: z.string().max(100), scenario: text, duration: z.string().max(100), scope: z.string().max(100),
  until: date.optional(), simulated: z.boolean().optional() });
export const CliAlertsSchema = z.array(z.object({ id: IdSchema, scenario: text, created_at: date.optional(),
  start_at: date.optional(), stop_at: date.optional(), events_count: z.number().int().nonnegative(),
  message: text.optional(), source: z.object({ ip: z.string().max(100).optional(), value: text.optional(), scope: text.optional(), cn: z.string().max(10).optional() }),
  decisions: z.array(CliDecisionSchema).max(10000).nullish(),
  events: z.array(z.object({ timestamp: date, meta: z.array(z.object({ key: text, value: text.default("") })).max(1000) })).max(10000).nullish(),
  meta: z.array(z.object({ key: text, value: text.default("") })).max(1000).nullish(),
})).max(10000);
export const CliAllowlistsSchema = z.array(z.object({ name: AllowlistName, description: text.optional(), created_at: date,
  items: z.array(z.object({ value: Cidr, description: text.optional(), created_at: date, expiration: date.optional() })).max(10000).nullable(),
})).max(1000);
export const CliBouncersSchema = z.array(z.object({ name: z.string().min(1).max(100), revoked: z.boolean(),
  created_at: date, last_pull: date.nullish() })).max(1000);
export const CliMachinesSchema = z.array(z.object({ machineId: z.string().min(1).max(100), isValidated: z.boolean().optional(),
  created_at: date.optional() })).max(1000);
export const CliHubItemSchema = z.object({ name: z.string().min(1).max(200), status: text.optional(),
  version: text.optional(), local_version: text.optional(), description: text.optional(),
  local_path: text.optional(), installed: z.boolean().optional(), tainted: z.boolean().optional(),
  up_to_date: z.boolean().optional(), tags: z.array(text).max(100).optional() });
export const CliHubSchema = z.record(z.string().max(100), z.array(CliHubItemSchema).max(10000));

export class CscliAbortedError extends Error {
  constructor(shutdown = false) { super(shutdown ? "CrowdSec command cancelled during shutdown" : "CrowdSec command cancelled"); }
}

export class CscliOutputLimitError extends Error {
  constructor() { super("CrowdSec command exceeded output limit"); }
}
const seconds = z.number().int().positive().max(Number.MAX_SAFE_INTEGER);
const AlertQuery = z.strictObject({ limit: z.number().int().min(1).max(2000),
  sinceSeconds: seconds.optional(), untilSeconds: seconds.optional(), ip: IpAddress.optional(),
  scenario: z.string().min(1).max(200).regex(/^[^\p{Cc}]+$/u).optional() });
export type AlertsQuery = z.infer<typeof AlertQuery>;
const DecisionFilters = z.strictObject({ sinceSeconds: seconds.optional(), value: Cidr.optional(),
  type: z.enum(["ban", "captcha"]).optional(), origin: z.string().min(1).max(100).regex(/^[^\p{C}]+$/u).optional() });
export type DecisionsRawFilters = z.infer<typeof DecisionFilters>;
const AlertsRawFilters = z.strictObject({ type: z.enum(["ban", "captcha"]), sinceSeconds: seconds.optional() });
export type AlertsRawFilters = z.infer<typeof AlertsRawFilters>;

export function createCscli(deps: { processes: CancellableProcesses; paths: Pick<Config, "cscliBinary" | "crowdsecDir"> }) {
  const { paths, processes } = deps;
  const shutdown = new AbortController();
  const inflight = new Set<Promise<string>>();
  const command = (args: string[], timeoutMs = 10000, format = "json", signal?: AbortSignal) => {
    const cancellation = signal ? AbortSignal.any([shutdown.signal, signal]) : shutdown.signal;
    const operation = (async () => {
      try {
        cancellation.throwIfAborted();
        const result = await processes.run([paths.cscliBinary, "-c", join(paths.crowdsecDir, "config.yaml"), "-o", format, ...args],
          { env: { HOME: paths.crowdsecDir }, timeoutMs, maxOutputBytes: 8 * 1024 * 1024, signal: cancellation });
        cancellation.throwIfAborted();
        if (result.stdoutTruncated || result.stderrTruncated) throw new CscliOutputLimitError();
        if (result.exitCode !== 0) throw new Error("Command failed");
        return result.stdout;
      } catch (error) {
        if (cancellation.aborted) throw new CscliAbortedError(shutdown.signal.aborted);
        if (error instanceof CscliOutputLimitError) throw error;
        throw new Error(`cscli ${args[0]} ${args[1]} failed or exceeded output limit`);
      }
    })();
    inflight.add(operation);
    return operation.finally(() => { inflight.delete(operation); });
  };
  const json = async <T>(args: string[], schema: z.ZodType<T>, signal?: AbortSignal): Promise<T> => {
    try { return schema.parse(JSON.parse(await command(args, undefined, undefined, signal)) as unknown); }
    catch (error) {
      if (error instanceof CscliAbortedError || (args[0] === "alerts" && error instanceof CscliOutputLimitError)) throw error;
      throw new Error(`cscli ${args[0]} ${args[1]} returned invalid data or failed`);
    }
  };
  const success = async (args: string[], signal?: AbortSignal, timeoutMs?: number) => { await command(args, timeoutMs, undefined, signal); };
  return {
    async abortAll(reason: unknown): Promise<void> {
      shutdown.abort(reason);
      await Promise.allSettled([...inflight]);
    },
    async decisionsRaw(input: DecisionsRawFilters = {}, signal?: AbortSignal) {
      const query = DecisionFilters.parse(input);
      const args = ["decisions", "list", "--limit=0"];
      if (query.sinceSeconds !== undefined) args.push(`--since=${query.sinceSeconds}s`);
      if (query.value !== undefined) args.push(`--value=${query.value}`);
      if (query.type !== undefined) args.push(`--type=${query.type}`);
      if (query.origin !== undefined) args.push(`--origin=${query.origin}`);
      const output = await command(args, undefined, "raw", signal);
      try { return parseRawDecisions(output); }
      catch { throw new Error("cscli decisions list returned invalid CSV"); }
    },
    async alertsRaw(input: AlertsRawFilters, signal?: AbortSignal) {
      const query = AlertsRawFilters.parse(input);
      const args = ["alerts", "list", "--limit=0", `--type=${query.type}`];
      if (query.sinceSeconds !== undefined) args.push(`--since=${query.sinceSeconds}s`);
      const output = await command(args, undefined, "raw", signal);
      try { return parseRawAlerts(output); }
      catch { throw new Error("cscli alerts list returned invalid CSV"); }
    },
    decisionsAdd(input: DecisionCreate, signal?: AbortSignal) {
      const value = DecisionCreateSchema.parse(input);
      return success(["decisions", "add", value.value.includes("/") ? "--range" : "--ip", value.value,
        "--duration", value.duration, "--type", value.type, `--reason=${value.reason}`], signal);
    },
    decisionsDelete: (id: number, signal?: AbortSignal) => success(["decisions", "delete", "--id", String(IdSchema.parse(id))], signal),
    decisionsDeleteByValue(value: string, signal?: AbortSignal) {
      const input = Cidr.parse(value);
      return success(["decisions", "delete", input.includes("/") ? "--range" : "--ip", input], signal);
    },
    alertsQuery(input: AlertsQuery, signal?: AbortSignal) {
      const query = AlertQuery.parse(input);
      const args = ["alerts", "list", `--limit=${query.limit}`];
      if (query.sinceSeconds !== undefined) args.push(`--since=${query.sinceSeconds}s`);
      if (query.untilSeconds !== undefined) args.push(`--until=${query.untilSeconds}s`);
      if (query.ip !== undefined) args.push(`--ip=${query.ip}`);
      if (query.scenario !== undefined) args.push(`--scenario=${query.scenario}`);
      return json(args, CliAlertsSchema.max(query.limit), signal);
    },
    async alertsCount(input: { sinceSeconds: number; scenarioPrefix?: string }, signal?: AbortSignal) {
      const query = z.strictObject({ sinceSeconds: seconds, scenarioPrefix: z.string().min(1).max(200).regex(/^[A-Za-z0-9][A-Za-z0-9/_-]*(?![\s\S])/).optional() }).parse(input);
      const output = await command(["alerts", "list", "--limit=0", `--since=${query.sinceSeconds}s`], undefined, "raw", signal);
      try { return countRawAlerts(output, query.scenarioPrefix); }
      catch { throw new Error("cscli alerts list returned invalid CSV"); }
    },
    allowlistsList: (signal?: AbortSignal) => json(["allowlists", "list"], CliAllowlistsSchema, signal),
    allowlistsCreate: (name: string, description: string, signal?: AbortSignal) => success(["allowlists", "create", AllowlistName.parse(name), `--description=${SecurityNote.parse(description)}`], signal),
    allowlistsAdd(name: string, value: string, note = "", expiration?: string, signal?: AbortSignal) {
      const args = ["allowlists", "add", AllowlistName.parse(name), Cidr.parse(value), `--comment=${SecurityNote.parse(note)}`];
      if (expiration !== undefined) args.push("--expiration", z.string().regex(/^[1-9][0-9]*[smh]$/).max(20).parse(expiration));
      return success(args, signal);
    },
    allowlistsRemove: (name: string, value: string, signal?: AbortSignal) => success(["allowlists", "remove", AllowlistName.parse(name), Cidr.parse(value)], signal),
    hubList: (signal?: AbortSignal) => json(["hub", "list"], CliHubSchema, signal),
    hubUpdate: (signal?: AbortSignal) => success(["hub", "update"], signal, 120000),
    hubUpgrade: (signal?: AbortSignal) => success(["hub", "upgrade"], signal, 120000),
    appsecRulesList: (signal?: AbortSignal) => json(["appsec-rules", "list"], CliHubSchema, signal),
    collectionsList: (signal?: AbortSignal) => json(["collections", "list"], CliHubSchema, signal),
    bouncersList: (signal?: AbortSignal) => json(["bouncers", "list"], CliBouncersSchema, signal),
    machinesList: (signal?: AbortSignal) => json(["machines", "list"], CliMachinesSchema, signal),
    machinesAdd: (signal?: AbortSignal) => success(["machines", "add", "npc", "--auto", "--force", "-f", join(paths.crowdsecDir, "local_api_credentials.yaml")], signal),
    bouncersDelete: (signal?: AbortSignal) => success(["bouncers", "delete", "npc-nginx"], signal),
    async bouncersAdd(signal?: AbortSignal) {
      try { return BouncerKey.parse((await command(["bouncers", "add", "npc-nginx"], 10000, "raw", signal)).trim()); }
      catch (error) { if (error instanceof CscliAbortedError) throw error; throw new Error("cscli bouncer registration failed"); }
    },
    async lapiStatus(signal?: AbortSignal): Promise<boolean> {
      try { await command(["lapi", "status"], 1000, undefined, signal); return true; }
      catch (error) { if (error instanceof CscliAbortedError) throw error; return false; }
    },
    capiRegister: (signal?: AbortSignal) => success(["capi", "register", "--file", join(paths.crowdsecDir, "online_api_credentials.yaml")], signal, 30000),
    async capiStatus(signal?: AbortSignal): Promise<boolean> {
      try { await command(["capi", "status"], 3000, undefined, signal); return true; }
      catch (error) { if (error instanceof CscliAbortedError) throw error; return false; }
    },
  };
}
export type Cscli = ReturnType<typeof createCscli>;
