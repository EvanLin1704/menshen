import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { IpsRulesUpdateSchema, IpsStatusSchema, TimestampSchema, z } from "@npc/shared";
import type { IpsRulesUpdate } from "@npc/shared";
import type { FileSystem } from "../adapters/fs";
import type { DatabaseConnection } from "../adapters/sqlite";
import type { ProcessAdapter } from "../adapters/spawn";
import type { Cscli } from "../crowdsec/cscli";
import { cancellableProcesses } from "../crowdsec/process";
import { exclusive } from "./common";
import type { Fetch } from "./common";
import { atomicFile, download } from "./download";
import { createIpsSocket, IpsSocketAbsentError } from "./ips-socket";
import type { IpsSocket } from "./ips-socket";
import type { IpsSwitch } from "./ips-switch";
import { extractIpsRules, verifyIpsArchiveDigest, IpsArchiveError, IpsArchiveDigest,
  IPS_ARCHIVE_NAME, IPS_ARCHIVE_LIMIT, IPS_CHECKSUM_LIMIT, IPS_EXPANDED_LIMIT } from "./ips-archive";

export const IPS_BINARY = "/usr/bin/suricata";
export const IPS_CONFIG = "/etc/npc/suricata/suricata.yaml";
export const IPS_RULES_URL = `https://rules.emergingthreats.net/open/suricata-8.0/${IPS_ARCHIVE_NAME}`;
export const IPS_RULES_LIMIT = IPS_EXPANDED_LIMIT;
const Metadata = z.strictObject({ count: z.number().int().min(0).max(1000000), updatedAt: TimestampSchema.nullable(),
  archiveDigest: IpsArchiveDigest.optional() });

export function createIps(deps: { files: FileSystem; db: DatabaseConnection; dataDir: string; spawn: ProcessAdapter;
  cscli: Pick<Cscli, "alertsCount">; fetch: Fetch; signal: AbortSignal; now: () => Date; power: IpsSwitch; socket?: IpsSocket }) {
  const root = join(deps.dataDir, "suricata"), active = join(root, "rules/active.rules"), previous = `${active}.previous`;
  const socket: IpsSocket = deps.socket ?? {
    status: (signal) => createIpsSocket(deps.files.resolve(join(root, "run/suricata-command.socket"))).status(signal),
    reload: (signal, allowEmpty) => createIpsSocket(deps.files.resolve(join(root, "run/suricata-command.socket"))).reload(signal, allowEmpty),
  };
  const processes = cancellableProcesses(deps.spawn);
  const metadata = (): z.infer<typeof Metadata> => {
    const row = deps.db.query<{ value: string }>("SELECT value FROM settings WHERE key = 'security.ips_rules'")[0];
    return row ? Metadata.parse(JSON.parse(row.value) as unknown) : { count: 0, updatedAt: null };
  };
  const save = (value: z.infer<typeof Metadata>) => deps.db.execute(
    "INSERT INTO settings(key, value, updated_at) VALUES ('security.ips_rules', ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at",
    [JSON.stringify(Metadata.parse(value)), deps.now().toISOString()]);
  const state = async (signal?: AbortSignal) => {
    try { return await socket.status(AbortSignal.any([deps.signal, ...(signal ? [signal] : [])])); }
    catch { return null; }
  };
  const result = (outcome: IpsRulesUpdate["outcome"], running: boolean, value = metadata(), error?: string) =>
    IpsRulesUpdateSchema.parse({ outcome, running, count: value.count, updatedAt: value.updatedAt, ...(error ? { error } : {}) });
  const update = exclusive(async (options: { signal?: AbortSignal; beforeActivate?: () => Promise<void> } = {}): Promise<IpsRulesUpdate> => {
    const signal = AbortSignal.any([deps.signal, AbortSignal.timeout(180000), ...(options.signal ? [options.signal] : [])]);
    const before = metadata();
    let temporary: string | undefined, swapped = false, hadActive = false;
    let running = false;
    try {
      const archive = await download(deps.fetch, IPS_RULES_URL, IPS_ARCHIVE_LIMIT, signal).catch(() => {
        throw new IpsArchiveError("IPS archive download failed or exceeds compressed size limit");
      });
      const digestBytes = await download(deps.fetch, `${IPS_RULES_URL}.md5`, IPS_CHECKSUM_LIMIT, signal).catch(() => {
        throw new IpsArchiveError("IPS archive checksum download failed or exceeds size limit");
      });
      if (!archive || !digestBytes) throw new IpsArchiveError("IPS archive or checksum download missing");
      const archiveDigest = verifyIpsArchiveDigest(archive, digestBytes);
      signal.throwIfAborted();
      hadActive = deps.files.exists(active, "file");
      if (hadActive && deps.files.fileSize(active) > IPS_RULES_LIMIT) throw new Error("Active IPS rules exceed limit");
      if (hadActive && before.archiveDigest === archiveDigest) return result("unchanged", (await state(signal)) !== null);
      const bytes = await extractIpsRules(archive, signal);
      deps.files.mkdir(join(root, "rules"));
      temporary = deps.files.temporaryDirectory(join(root, "rules/.validate-"));
      const candidate = join(temporary, `${randomUUID()}.rules`);
      deps.files.writeFile(candidate, bytes, true);
      const validation = await processes.run([IPS_BINARY, "-T", "-c", IPS_CONFIG, "-S", candidate, "-l", temporary,
        "--init-errors-fatal"], { env: {}, timeoutMs: 90000, maxOutputBytes: 65536, signal });
      if (validation.exitCode !== 0 || validation.stdoutTruncated || validation.stderrTruncated) throw new Error("IPS rules validation failed");
      const count = Metadata.shape.count.min(1).parse((bytes.toString("utf8").match(/^(?:alert|drop|reject|pass)\s/gm) ?? []).length);
      await options.beforeActivate?.();
      signal.throwIfAborted();
      if (hadActive) atomicFile(deps.files, previous, deps.files.readFile(active));
      else deps.files.remove(previous);
      deps.files.rename(candidate, active); swapped = true;
      deps.files.chmod(active, 0o640);
      let next = { count, updatedAt: deps.now().toISOString() };
      try { next = await socket.reload(signal); running = true; }
      catch (error) { if (!(error instanceof IpsSocketAbsentError)) throw error; }
      signal.throwIfAborted();
      save({ ...next, archiveDigest });
      return result("applied", running, next);
    } catch (error) {
      let outcome: IpsRulesUpdate["outcome"] = "failed";
      if (swapped) {
        try {
          if (hadActive) { atomicFile(deps.files, active, deps.files.readFile(previous)); deps.files.chmod(active, 0o640); } else deps.files.remove(active);
          try { await socket.reload(AbortSignal.timeout(90000), !hadActive); running = true; }
          catch (error) { if (!(error instanceof IpsSocketAbsentError)) throw error; running = false; }
          save(before); outcome = "rolled_back";
        } catch { outcome = "failed"; }
      }
      if (options.signal?.aborted || deps.signal.aborted) throw new Error("IPS rules update cancelled");
      return result(outcome, running, before, error instanceof IpsArchiveError ? error.message : undefined);
    } finally { if (temporary) deps.files.remove(temporary, true); }
  });
  return { update, enabled: deps.power.enabled, set: deps.power.set, start: deps.power.start, async status() {
    const [live, container, alertsLast24h] = await Promise.all([state(), deps.power.contact(), deps.cscli.alertsCount({ sinceSeconds: 86400, scenarioPrefix: "crowdsecurity/suricata-" }, deps.signal)]);
    return IpsStatusSchema.parse({ installed: deps.files.exists(IPS_BINARY, "file") && deps.files.exists(IPS_CONFIG, "file"),
      enabled: deps.power.enabled(), container: container || live !== null, running: live !== null,
      version: live?.version ?? null, uptimeSeconds: live?.uptimeSeconds ?? null,
      rules: live?.rules ?? { loaded: null, failed: null, updatedAt: metadata().updatedAt },
      capture: live?.capture ?? { packets: null, drops: null }, alertsLast24h });
  } };
}
