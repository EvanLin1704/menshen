import { expect, test } from "bun:test";
import { join } from "node:path";
import { run } from "../adapters/spawn";
import { createFileSystem } from "../adapters/fs";
import { createTestLayout } from "../testing/fixtures";
import { renderGeneration } from "./render";
import type { RenderModel } from "./render";
import { streamCountryModels, streamModels } from "./render/stream.fixtures";
import { renderStreamBans } from "./render/stream-bans";

const integration = process.env.NPC_INTEGRATION === "1" ? test : test.skip;
const image = process.env.NPC_NGINX_IMAGE ?? "ghcr.io/evanlin1704/menshen:dev";
const source = join(import.meta.dir, "fixtures/GeoIP2-Country-Test.mmdb");
const versions = join(import.meta.dir, "../../../image/versions.env");
const sourceFiles = createFileSystem({ writable: [], readOnlyFiles: [source, versions] });
const docker = async (args: string[], allowFailure = false) => {
  const result = await run(["/usr/bin/docker", ...args], { env: { PATH: "/usr/bin:/bin" }, timeoutMs: 60_000, maxOutputBytes: 32_768 });
  if (!allowFailure && result.exitCode !== 0) throw new Error(`Docker integration command failed: ${result.stderr}${result.stdout}`);
  return result;
};
function prepare(f: ReturnType<typeof createTestLayout>) {
  f.files.mkdir(join(f.config.dataDir, "nginx")); f.files.mkdir(join(f.config.dataDir, "geoip"));
  f.files.writeFile(join(f.config.dataDir, "geoip/dbip-country-lite.mmdb"), sourceFiles.readFile(source));
  f.files.writeText(join(f.config.dataDir, "nginx/stream-bans.conf"), renderStreamBans([
    { id: 1, alertId: 1, value: "203.0.113.5", type: "ban", scope: "Ip", expiration: "1h", simulated: false, origin: "cscli", reason: "S1", eventsCount: 1 },
    { id: 2, alertId: 2, value: "2001:db8::/32", type: "ban", scope: "Range", expiration: "1h", simulated: false, origin: "cscli", reason: "S1", eventsCount: 1 },
  ]).content);
  f.files.writeText(join(f.config.dataDir, "nginx.conf"), "pid /run/nginx.pid;\nerror_log stderr;\nevents {}\nstream { include /data/nginx/stream/*.conf; }\n");
  return ["--user", `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`, "--read-only", "--cap-drop", "ALL",
    "--security-opt", "no-new-privileges", "--tmpfs", "/run:mode=1777", "--tmpfs", "/run/npc:mode=1777", "-v", `${f.config.dataDir}:/data:ro`];
}
function writeModel(f: ReturnType<typeof createTestLayout>, model: RenderModel) {
  const directory = join(f.config.dataDir, "nginx/stream");
  f.files.remove(directory, true); f.files.mkdir(directory);
  for (const [path, content] of renderGeneration(model)) {
    if (path.startsWith("stream/")) f.files.writeText(join(f.config.dataDir, "nginx", path), content);
  }
}

integration("real image: rendered TCP/UDP streams with bans, allowlist and country rules pass nginx -t (IP and hostname upstreams)", async () => {
  const f = createTestLayout();
  try {
    const mounts = prepare(f);
    const models = [["source protection", streamModels().get("both")!],
      ["country IP", streamCountryModels().get("allow-ip")!], ["country hostname", streamCountryModels().get("deny-hostname")!]] as const;
    for (const [name, model] of models) {
      writeModel(f, model);
      const result = await docker(["run", "--rm", ...mounts, "--entrypoint", "/usr/local/sbin/nginx", image, "-t", "-c", "/data/nginx.conf"]);
      expect(result.stderr).toContain("test is successful"); console.log(`NGINX -t PASS: ${name}`);
    }
  } finally { f.cleanup(); }
}, 200_000);

integration("real image: country maps resolve hostname upstream variables at connection time for TCP and UDP", async () => {
  const f = createTestLayout(), suffix = `${process.pid}-${Date.now()}`;
  const network = `npc-s1-country-${suffix}`, upstream = `npc-s1-upstream-${suffix}`, gateway = `npc-s1-gateway-${suffix}`;
  try {
    const mounts = prepare(f), model = streamCountryModels().get("allow-hostname")!;
    Object.assign(model.streams[0]!, { forwardingHost: "stream-upstream", forwardingPort: 19002, allowedSources: [] });
    writeModel(f, model);
    f.files.writeText(join(f.config.dataDir, "upstream.conf"), 'pid /run/upstream.pid;\nerror_log stderr;\nevents {}\nstream { server { listen 19002; return "country-upstream"; } server { listen 19002 udp; return "country-upstream"; } }\n');
    const bunImage = /^BUN_IMAGE='([^']+)'$/m.exec(sourceFiles.readText(versions))?.[1];
    if (!bunImage) throw new Error("Missing pinned Bun integration image");
    await docker(["network", "create", network]);
    await docker(["run", "-d", "--name", upstream, "--network", network, "--network-alias", "stream-upstream", ...mounts,
      "--entrypoint", "/usr/local/sbin/nginx", image, "-c", "/data/upstream.conf", "-g", "daemon off;"]);
    await docker(["run", "-d", "--name", gateway, "--network", network, "--network-alias", "stream-gateway", ...mounts,
      "--entrypoint", "/usr/local/sbin/nginx", image, "-c", "/data/nginx.conf", "-g", "daemon off;"]);
    const client = `
const deadline = setTimeout(() => { console.error("Stream probe timed out"); process.exit(1); }, 5000);
try {
  const address = (await Bun.dns.lookup("stream-gateway", { family: 4 }))[0].address;
  const tcp = await new Promise((resolve, reject) => {
    Bun.connect({ hostname: address, port: 19022, socket: {
      data(socket, bytes) { resolve(bytes.toString()); socket.end(); },
      error(_socket, error) { reject(error); },
    } }).catch(reject);
  });
  let received;
  const packet = new Promise(resolve => { received = resolve; });
  const udp = await Bun.udpSocket({ socket: { data(_socket, bytes) { received(bytes.toString()); } } });
  try { udp.send("probe", 19022, address); const value = await packet;
    if (tcp !== "country-upstream" || value !== "country-upstream") throw new Error("Unexpected stream response");
    console.log("TCP/UDP hostname country maps passed at connection time (LAN/empty country)");
  } finally { udp.close(); }
} finally { clearTimeout(deadline); }
`;
    const result = await docker(["run", "--rm", "--network", network, "--user", `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`,
      "--read-only", "--cap-drop", "ALL", "--tmpfs", "/tmp:mode=1777", "--entrypoint", "/usr/local/bin/bun", bunImage, "-e", client]);
    expect(result.stdout).toContain("TCP/UDP hostname country maps passed"); console.log(result.stdout.trim());
  } catch (error) {
    console.log((await docker(["logs", gateway], true)).stderr); throw error;
  } finally {
    await docker(["rm", "-f", gateway], true); await docker(["rm", "-f", upstream], true);
    await docker(["network", "rm", network], true); f.cleanup();
  }
}, 240_000);
