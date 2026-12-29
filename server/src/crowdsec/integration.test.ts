import { expect, test } from "bun:test";
import { join, resolve } from "node:path";
import { createTestLayout } from "../testing/fixtures";
import { run } from "../adapters/spawn";

test.skipIf(process.env.NPC_INTEGRATION !== "1")("real rootless image bootstraps offline and enforces AppSec modes with authenticated requests", async () => {
  const f = createTestLayout();
  const name = `npc-t22-integration-${process.pid}-${Date.now()}`;
  const image = process.env.NPC_TEST_IMAGE ?? "ghcr.io/evanlin1704/menshen:dev";
  const builder = process.env.NPC_TEST_BUILDER ?? "npc-t03-probe:local";
  const user = `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`;
  const docker = async (args: string[], timeoutMs = 60000) => run(["/usr/bin/docker", ...args], {
    env: { PATH: "/usr/bin:/bin", DOCKER_CONFIG: "/tmp/npc-t2.2-docker" }, timeoutMs, maxOutputBytes: 2 * 1024 * 1024 });
  try {
    const compiled = await docker(["run", "--rm", "--user", user, "-v", `${resolve(import.meta.dir, "../../..")}:/build:ro`,
      "-v", `${f.config.runDir}:/evidence`, "--entrypoint", "/usr/local/bin/bun", builder,
      "build", "--compile", "--target=bun-linux-x64-musl", "--compile-executable-path=/tmp/bun-musl/bun-linux-x64-musl/bun",
      "/build/server/src/crowdsec/probe.ts", "--outfile", "/evidence/probe"]);
    if (compiled.exitCode) throw new Error(compiled.stderr);
    const result = await docker(["run", "--rm", "--name", name, "--user", user, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
      "--tmpfs", "/run:mode=1777", "--tmpfs", "/tmp:mode=1777", "-v", `${f.config.dataDir}:/data`,
      "-v", `${join(f.config.runDir, "probe")}:/probe:ro`, "--entrypoint", "/probe", image], 90000);
    if (result.exitCode) throw new Error((result.stdout + result.stderr).slice(-12000));
    expect(result.stdout).toContain("CROWDSEC INTEGRATION PASS");
    expect(result.stdout).toContain("SEED SYNC INTEGRATION PASS");
    console.log(result.stdout.split("\n").filter((line) => /APPSEC |CROWDSEC INTEGRATION PASS|SEED SYNC INTEGRATION PASS|listeners ready/.test(line)).join("\n"));
  } finally { await docker(["rm", "-f", name]); f.cleanup(); }
}, 120000);
