import { isAbsolute, join } from "node:path";
import { z, AcmeCertificateRequestSchema, Email } from "@npc/shared";
import type { ProcessAdapter } from "../adapters/spawn";
import type { FileSystem } from "../adapters/fs";
import { AcmeSettingsSchema, caBundlePath } from "./settings";
import type { ServerAdapter } from "../adapters/serve";
import { createCloudflareClient } from "./cloudflare";
import { startDnsHook } from "./dns-hook";
import { redactOutput } from "./redact";
export { redactOutput } from "./redact";

const AbsolutePath = z.string().min(1).refine((path) => isAbsolute(path) && !/[\0\\]/.test(path) && !path.split("/").includes(".."));
const ArgsSchema = z.strictObject({
  settings: AcmeSettingsSchema.extend({ email: Email }),
  certificate: AcmeCertificateRequestSchema,
  dataDir: AbsolutePath.default("/data"),
});
export type LegoInput = z.input<typeof ArgsSchema>;

export function issueArgs(input: LegoInput): string[] {
  const { settings, certificate, dataDir } = ArgsSchema.parse(input);
  const args = ["run", "--accept-tos", "--email", settings.email, "--server", settings.directoryUrl,
    "--path", join(dataDir, "acme"), "--key-type", (certificate.keyType ?? settings.keyType).toUpperCase()];
  if (settings.profile) args.push("--profile", settings.profile);
  if (certificate.challenge === "http-01") args.push("--http", "--http.webroot", join(dataDir, "acme", "webroot"));
  else args.push("--dns", "httpreq", "--dns.propagation.wait", "30s");
  for (const domain of certificate.domainNames) args.push("-d", domain);
  return args;
}
export function renewArgs(input: LegoInput, force = false): string[] {
  z.boolean().parse(force);
  return [...issueArgs(input), "--renew-days", "30", "--no-random-sleep", ...(force ? ["--renew-force"] : [])];
}
const ResultSchema = z.strictObject({
  exitCode: z.number().int(), durationMs: z.number().nonnegative(), stdout: z.string().max(65536),
  stderr: z.string().max(65536), stdoutTruncated: z.boolean(), stderrTruncated: z.boolean(),
});
export function createLegoRunner(deps: { spawn: ProcessAdapter; files: FileSystem; legoBinary: string; dataDir: string;
  serve?: ServerAdapter; cloudflareFetch?: typeof fetch }) {
  AbsolutePath.parse(deps.legoBinary);
  AbsolutePath.parse(deps.dataDir);
  return async (input: LegoInput, options: { renew?: boolean; force?: boolean; token?: () => string } = {}) => {
    const parsed = ArgsSchema.parse(input);
    const env: Record<string, string> = {};
    if (parsed.settings.caBundlePath) env.LEGO_CA_CERTIFICATES = caBundlePath(parsed.settings.caBundlePath, deps.dataDir, deps.files);
    let token: string | undefined;
    let hook: ReturnType<typeof startDnsHook> | undefined;
    try {
      if (parsed.certificate.challenge === "dns-01") {
        token = z.string().min(1).max(4096).regex(/^[^\s\p{Cc}]+$/u).parse(options.token?.());
        hook = startDnsHook(parsed.certificate.domainNames, createCloudflareClient(token, deps.cloudflareFetch), deps.serve);
        env.HTTPREQ_ENDPOINT = hook.endpoint;
        env.HTTPREQ_USERNAME = hook.username;
        env.HTTPREQ_PASSWORD = hook.password;
        env.HTTPREQ_HTTP_TIMEOUT = "60";
        env.LEGO_DISABLE_CNAME_SUPPORT = "true";
      }
      const raw = await deps.spawn.run([deps.legoBinary, ...(options.renew ? renewArgs(input, options.force) : issueArgs(input))],
        { env, timeoutMs: 600_000, maxOutputBytes: 65536 });
      const result = ResultSchema.parse({ ...raw, stdout: redactOutput(raw.stdout, token, hook?.password), stderr: redactOutput(raw.stderr, token, hook?.password) });
      if (result.exitCode !== 0) {
        const timeout = result.durationMs >= 600_000 ? " (10-minute timeout)" : "";
        throw new Error(`lego exited ${result.exitCode}${timeout}: ${result.stderr || result.stdout}`.slice(0, 65536));
      }
      return result;
    } catch (error) {
      throw new Error(redactOutput(error instanceof Error ? error.message : "lego execution failed", token, hook?.password));
    } finally {
      try { await hook?.stop(); }
      catch { throw new Error("DNS challenge hook shutdown failed"); }
    }
  };
}
