import { expect, test } from "bun:test";
import { join } from "node:path";
import { createFileSystem } from "../adapters/fs";
import { run } from "../adapters/spawn";
import { createTestLayout } from "../testing/fixtures";
import { goldenModels, proxyModel, resource } from "./fixtures";
import { renderGeneration } from "./render";
import { hashPassword } from "./htpasswd";
import { prepareHttpd } from "./probes/httpd";
import { securityModels, serverCertificate, clientCertificate } from "./render/security.fixtures";
import type { RenderModel } from "./render";
import { CountryCode, CountryCodes, IpAddress } from "@npc/shared";

const integration = process.env.NPC_INTEGRATION === "1" ? test : test.skip;
integration("real image: all render branches pass nginx -t; bcrypt, CIDR, ACME, 444, rejected SNI and HTTP/3", async () => {
  const f = createTestLayout();
  const suffix = `${process.pid}-${Date.now()}`;
  const nginxName = `npc-t12-nginx-${suffix}`;
  const upstreamName = `npc-t12-upstream-${suffix}`;
  const image = process.env.NPC_NGINX_IMAGE ?? "ghcr.io/evanlin1704/menshen:dev";
  const sourceConfig = join(import.meta.dir, "../../../image/rootfs/etc/nginx/nginx.conf");
  const versionsPath = join(import.meta.dir, "../../../image/versions.env");
  const sourceFiles = createFileSystem({ writable: [], readOnlyFiles: [sourceConfig, versionsPath] });
  const pins = new Map(sourceFiles.readText(versionsPath).split("\n").flatMap((line) => {
    const match = /^(CURL_IMAGE|ALPINE_IMAGE)='([^']+)'$/.exec(line);
    return match?.[1] && match[2] ? [[match[1], match[2]]] : [];
  }));
  const docker = async (args: string[], allowFailure = false) => {
    const result = await run(["/usr/bin/docker", ...args], { env: { PATH: "/usr/bin:/bin" }, timeoutMs: 30000 });
    if (!allowFailure && result.exitCode !== 0) throw new Error(`docker ${args.slice(0, 3).join(" ")}: ${result.stderr}${result.stdout}`);
    return result;
  };
  const waitForDevPorts = async () => {
    const deadline = performance.now() + 120000;
    let reported = false;
    for (;;) {
      const listeners = await run(["/usr/bin/ss", "-H", "-ltnu", "sport = :18080 or sport = :18443 or sport = :18081"], { env: { PATH: "/usr/bin:/bin" }, timeoutMs: 5000 });
      if (listeners.exitCode !== 0) throw new Error(`Cannot check dev ports: ${listeners.stderr}`);
      if (!listeners.stdout.trim()) return;
      if (!reported) { console.log("Waiting for shared dev ports; another ticket may be running its gate"); reported = true; }
      if (performance.now() >= deadline) throw new Error("Dev ports remained busy for two minutes; retry after the other gate finishes");
      await new Promise((resolve) => setTimeout(resolve, 2000));
    }
  };
  const user = `${process.getuid?.() ?? 1000}:${process.getgid?.() ?? 1000}`;
  const mounts = ["--user", user, "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--tmpfs", "/run:mode=1777", "--tmpfs", "/run/nginx:mode=1777", "--tmpfs", "/run/npc:mode=1777", "--tmpfs", "/tmp:mode=1777", "-v", `${f.config.dataDir}:/data`];
  const curl = async (args: string[], allowFailure = false) => docker(["run", "--rm", "--network", "host", pins.get("CURL_IMAGE") ?? "", "curl", "--noproxy", "*", "--max-time", "5", "-sS", ...args], allowFailure);
  const writeModel = (model: RenderModel) => {
    const directory = join(f.config.dataDir, "nginx/gen-1");
    if (f.files.exists(directory)) f.files.remove(directory, true);
    f.files.mkdir(join(directory, "http")); f.files.mkdir(join(directory, "stream"));
    for (const [path, content] of renderGeneration(model)) {
      f.files.mkdir(join(directory, path.slice(0, path.lastIndexOf("/"))));
      f.files.writeText(join(directory, path), content.replace(/listen 80(?=[ ;])/g, "listen 18080").replace(/listen 443(?=[ ;])/g, "listen 18443"));
    }
  };
  try {
    await waitForDevPorts();
    f.files.mkdir(join(f.config.dataDir, "certs/bootstrap"));
    f.files.mkdir(join(f.config.dataDir, "www"));
    f.files.writeText(join(f.config.dataDir, "www/index.html"), "npc-integration-upstream\n");
    f.files.writeText(join(f.config.dataDir, "nginx.conf"), sourceFiles.readText(sourceConfig));
    await docker(["run", "--rm", ...mounts, "--entrypoint", "/usr/local/bin/openssl", image, "req", "-config", "/dev/null", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-keyout", "/data/certs/bootstrap/key.pem", "-out", "/data/certs/bootstrap/cert.pem", "-days", "1", "-subj", "/CN=integration.test"]);
    f.files.mkdir(join(f.config.dataDir, "certs/3"));
    f.files.writeText(join(f.config.dataDir, "certs/3/fullchain.pem"), f.files.readText(join(f.config.dataDir, "certs/bootstrap/cert.pem")));
    f.files.writeText(join(f.config.dataDir, "certs/3/privkey.pem"), f.files.readText(join(f.config.dataDir, "certs/bootstrap/key.pem")));
    f.files.mkdir(join(f.config.dataDir, "certs/4"));
    await docker(["run", "--rm", ...mounts, "--entrypoint", "/usr/local/bin/openssl", image, "req", "-config", "/dev/null", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-keyout", "/data/certs/4/key.pem", "-out", "/data/certs/4/fullchain.pem", "-days", "1", "-subj", "/CN=Test-Client-CA", "-addext", "basicConstraints=critical,CA:TRUE"]);
    await docker(["run", "--rm", ...mounts, "--entrypoint", "/usr/local/bin/openssl", image, "req", "-config", "/dev/null", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-noenc", "-keyout", "/data/client.key", "-out", "/data/client.csr", "-subj", "/CN=accepted-client"]);
    await docker(["run", "--rm", ...mounts, "--entrypoint", "/usr/local/bin/openssl", image, "x509", "-req", "-in", "/data/client.csr", "-CA", "/data/certs/4/fullchain.pem", "-CAkey", "/data/certs/4/key.pem", "-set_serial", "2", "-days", "1", "-out", "/data/client.pem"]);
    await docker(["run", "--rm", ...mounts, "--entrypoint", "/usr/local/sbin/nginx", image, "-t", "-c", "/data/nginx.conf"]);
    f.files.mkdir(join(f.config.dataDir, "nginx"));
    f.files.symlink("gen-1", join(f.config.dataDir, "nginx/current"));
    for (const [name, model] of goldenModels()) {
      writeModel(model);
      await docker(["run", "--rm", ...mounts, "--entrypoint", "/usr/local/sbin/nginx", image, "-t", "-c", "/data/nginx.conf"]);
      console.log(`NGINX -t PASS: ${name}`);
    }
    const mmdb = process.env.NPC_GEOIP_MMDB;
    if (mmdb) {
      const source = createFileSystem({ writable: [], readOnlyFiles: [mmdb] });
      f.files.mkdir(join(f.config.dataDir, "geoip"));
      f.files.writeText(join(f.config.dataDir, "geoip/dbip.base64"), source.readFile(mmdb).toString("base64"));
      await docker(["run", "--rm", ...mounts, "--entrypoint", "/usr/local/bin/openssl", image, "base64", "-d", "-A", "-in", "/data/geoip/dbip.base64", "-out", "/data/geoip/dbip-country-lite.mmdb"]);
    } else console.log("GEOIP SKIP: NPC_GEOIP_MMDB is unset; no database is downloaded");
    for (const [name, model] of securityModels()) {
      if (model.geoipAvailable && !mmdb) continue;
      writeModel(model);
      await docker(["run", "--rm", ...mounts, "--entrypoint", "/usr/local/sbin/nginx", image, "-t", "-c", "/data/nginx.conf"]);
      console.log(`NGINX -t SECURITY PASS: ${name}`);
    }
    const model = proxyModel();
    const host = model.proxyHosts[0];
    if (!host) throw new Error("Missing fixture");
    host.http3 = true;
    const auth = { ...structuredClone(host), id: 2, domainNames: ["auth.test"], accessListId: 1 };
    const denied = { ...structuredClone(host), id: 3, domainNames: ["denied.test"], accessListId: 2 };
    model.proxyHosts.push(auth, denied);
    model.accessLists = [
      { ...resource, name: "Bcrypt", satisfyAny: false, passAuth: false, clients: [], auth: [{ username: "tester", passwordHash: await hashPassword("test-password-123") }] },
      { ...resource, id: 2, name: "Deny", satisfyAny: false, passAuth: false, clients: [{ address: "127.0.0.0/8", directive: "deny" }], auth: [] },
    ];
    writeModel(model);
    const httpd = await prepareHttpd(f.files, join(f.config.dataDir, "helper"));
    await waitForDevPorts();
    await docker(["run", "-d", "--name", upstreamName, "--network", "host", "--user", user, "--cap-drop", "ALL", "-v", `${f.config.dataDir}/www:/www:ro`, "-v", `${httpd}:/usr/local/bin/busybox:ro`, pins.get("ALPINE_IMAGE") ?? "", "/usr/local/bin/busybox", "httpd", "-f", "-p", "18099", "-h", "/www"]);
    await docker(["run", "-d", "--name", nginxName, "--network", "host", ...mounts, "--entrypoint", "/usr/local/sbin/nginx", image, "-c", "/data/nginx.conf", "-g", "daemon off;"]);
    expect((await curl(["http://127.0.0.1:18099/"])).stdout).toBe("npc-integration-upstream\n");
    const closed = await curl(["http://127.0.0.1:18080/"], true);
    expect([52, 56]).toContain(closed.exitCode);
    const challenge = await curl(["-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:18080/.well-known/acme-challenge/x"]);
    expect(challenge.stdout).toBe("404");
    const unknown = await curl(["-k", "--resolve", "unknown.test:18443:127.0.0.1", "https://unknown.test:18443/"], true);
    expect(unknown.exitCode).toBe(35);
    const protocol = await curl(["-k", "--http3-only", "--resolve", "acceptance.test:18443:127.0.0.1", "-w", "\n%{http_version} %{http_code}", "https://acceptance.test:18443/"]);
    expect(protocol.stdout).toBe("npc-integration-upstream\n\n3 200");
    const noAuth = await curl(["-H", "Host: auth.test", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:18080/"]);
    expect(noAuth.stdout).toBe("401");
    const withAuth = await curl(["-H", "Host: auth.test", "-u", "tester:test-password-123", "-w", "%{http_code}", "http://127.0.0.1:18080/"]);
    expect(withAuth.stdout).toBe("npc-integration-upstream\n200");
    const wrongAuth = await curl(["-H", "Host: auth.test", "-u", "tester:wrong-password", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:18080/"]);
    expect(wrongAuth.stdout).toBe("401");
    const forbidden = await curl(["-H", "Host: denied.test", "-o", "/dev/null", "-w", "%{http_code}", "http://127.0.0.1:18080/"]);
    expect(forbidden.stdout).toBe("403");
    console.log("REAL IMAGE PASS: bcrypt 401/200/401; CIDR 403; unknown host 444; ACME 404; SNI rejected; HTTP/3 200");
    await docker(["rm", "-f", nginxName]);
    const secured: RenderModel = proxyModel();
    const base = secured.proxyHosts[0]!;
    base.forwardHost = "host.docker.internal";
    secured.hosts = ["host.docker.internal"];
    const rate = { ...structuredClone(base), domainNames: ["rate.test"], rateLimitPreset: "strict" as const, headerPreset: "strict" as const };
    const forwardAuth = { ...structuredClone(base), id: 2, domainNames: ["forward.test"], http3: true, forwardAuthUrl: "http://127.0.0.1:81/verify", forwardHost: "127.0.0.1", forwardPort: 81 };
    const mtls = { ...structuredClone(base), id: 3, domainNames: ["mtls.test"], clientCaCertificateId: 4 };
    const custom = { ...structuredClone(base), id: 4, domainNames: ["csp.test"], headerPreset: "custom" as const, customCsp: "default-src https:; report-uri https://csp.test/$uri; sandbox {literal} \\end" };
    secured.proxyHosts = [rate, forwardAuth, mtls, custom];
    secured.certificates = [serverCertificate, clientCertificate];
    secured.settings.security.privacyLogging = true;
    secured.geoipAvailable = Boolean(mmdb);
    secured.settings.security.geoip.enabled = Boolean(mmdb);
    const gateway = IpAddress.parse((await docker(["network", "inspect", "bridge", "--format", "{{(index .IPAM.Config 0).Gateway}}"])).stdout.trim());
    secured.settings.security.trustedProxies.manual = ["127.0.0.1/32", `${gateway}/32`];
    secured.settings.security.adminHost = { enabled: true, domainName: "admin.test", certificateId: 3, allowCidrs: ["127.0.0.1/32", `${gateway}/32`], clientCaCertificateId: null, http3: true };
    const startSecurity = async (model: RenderModel) => {
      await waitForDevPorts();
      writeModel(model);
      f.files.writeText(join(f.config.dataDir, "nginx/gen-1/http/99-test-stub.conf"), `server {
    listen 127.0.0.1:81;
    real_ip_header X-Forwarded-For;
    ${mmdb ? 'location = /country { return 200 "$npc_geo_country"; }' : ""}
    location = /nonce {
        add_header Content-Security-Policy "default-src 'self'; style-src 'self' 'nonce-test'";
        return 200 "nonce-policy";
    }
    location = /verify {
        if ($http_x_original_url ~ "^https?:///") { return 400; }
        if ($http_authorization != "allow") { return 401; }
        add_header Remote-User tester;
        add_header Remote-Email tester@example.test;
        add_header Remote-Groups admins;
        return 204;
    }
    location / { return 200 "$http_x_forwarded_proto|$http_remote_user|$http_remote_email|$http_remote_groups|$npc_log_addr"; }
}
`);
      await docker(["run", "--rm", "--add-host", "host.docker.internal:host-gateway", ...mounts, "--entrypoint", "/usr/local/sbin/nginx", image, "-t", "-c", "/data/nginx.conf"]);
      await docker(["run", "-d", "--name", nginxName, "--add-host", "host.docker.internal:host-gateway", "-p", "18080:18080", "-p", "18443:18443", "-p", "18443:18443/udp", ...mounts, "--entrypoint", "/usr/local/sbin/nginx", image, "-c", "/data/nginx.conf", "-g", "daemon off;"]);
    };
    await startSecurity(secured);
    const status = async (domain: string, path = "/", extra: string[] = []) => (await curl(["-H", `Host: ${domain}`, "-o", "/dev/null", "-w", "%{http_code}", ...extra, `http://127.0.0.1:18080${path}`])).stdout;
    const strict = await curl(["-D", "-", "-H", "Host: rate.test", "http://127.0.0.1:18080/"]);
    for (const header of ["content-security-policy:", "permissions-policy:", "cross-origin-opener-policy:", "x-frame-options:"]) expect(strict.stdout.toLowerCase()).toContain(header);
    const burst = await curl(["--parallel", "--parallel-immediate", "--parallel-max", "20", "-H", "Host: rate.test", "-w", "%{http_code}\n", ...Array.from({ length: 20 }, () => ["-o", "/dev/null", "http://127.0.0.1:18080/"]).flat()]);
    expect(burst.stdout.match(/429/g)?.length ?? 0).toBeGreaterThan(0);
    expect(await status("forward.test")).toBe("401");
    expect(await status("forward.test", "/npc-forward-auth")).toBe("404");
    expect(await status("forward.test", "/.well-known/acme-challenge/missing")).toBe("404");
    const passed = await curl(["-H", "Host: forward.test", "-H", "Authorization: allow", "-H", "Remote-User: forged", "-H", "X-Forwarded-For: 127.0.0.1", "http://127.0.0.1:18080/"]);
    expect(passed.stdout).toBe("http|tester|tester@example.test|admins|127.0.0.0");
    const passedHttp3 = await curl(["-k", "--http3-only", "--resolve", "forward.test:18443:127.0.0.1", "-H", "Authorization: allow", "-H", "X-Forwarded-For: 127.0.0.1", "https://forward.test:18443/"]);
    expect(passedHttp3.stdout).toBe("https|tester|tester@example.test|admins|127.0.0.0");
    const customHeaders = await curl(["-D", "-", "-H", "Host: csp.test", "http://127.0.0.1:18080/"]);
    expect(customHeaders.stdout).toContain(`Content-Security-Policy: ${custom.customCsp}\r\n`);
    const noClient = await curl(["-k", "--resolve", "mtls.test:18443:127.0.0.1", "-o", "/dev/null", "-w", "%{http_code}", "https://mtls.test:18443/"]);
    expect(["400", "496"]).toContain(noClient.stdout);
    expect(await status("mtls.test")).toBe("301");
    const accepted = await docker(["run", "--rm", "--network", "host", "-v", `${f.config.dataDir}:/data:ro`, pins.get("CURL_IMAGE") ?? "", "curl", "--noproxy", "*", "--max-time", "5", "-ksS", "--cert", "/data/client.pem", "--key", "/data/client.key", "--resolve", "mtls.test:18443:127.0.0.1", "https://mtls.test:18443/"]);
    expect(accepted.stdout).toBe("npc-integration-upstream\n");
    const admin = await curl(["-k", "--http3-only", "-H", "X-Forwarded-For: 127.0.0.1", "--resolve", "admin.test:18443:127.0.0.1", "https://admin.test:18443/"]);
    expect(admin.stdout).toBe("https||||127.0.0.0");
    const nonce = await curl(["-k", "--resolve", "admin.test:18443:127.0.0.1", "-D", "-", "https://admin.test:18443/nonce"]);
    expect(nonce.stdout.match(/content-security-policy:/gi)).toHaveLength(1);
    expect(nonce.stdout).toContain("style-src 'self' 'nonce-test'");
    for (const [address, anonymized] of [["198.51.100.123", "198.51.100.0"], ["2001:db8:abcd:1234::1", "2001:db8:abcd::"], ["2001:db8::1", "2001:db8:0::"], ["2001::1", "2001:0:0::"], ["::1", "::"], ["::ffff:192.0.2.1", "::"]]) {
      const result = await curl(["-H", "Host: forward.test", "-H", "Authorization: allow", "-H", `X-Forwarded-For: ${address}`, "http://127.0.0.1:18080/"]);
      expect(result.stdout).toEndWith(`|${anonymized}`);
    }
    const accessLog = (await docker(["logs", nginxName])).stdout;
    expect(accessLog).toContain('"remote_addr":"198.51.100.0"');
    expect(accessLog).not.toContain('"remote_addr":"198.51.100.123"');
    console.log("SECURITY PASS: strict burst 429; strict headers; literal CSP; forward-auth 401/200 and identity headers; ACME exemption; mTLS 400/200 and HTTP redirect; admin HTTP/3 with X-Forwarded-Proto https; IPv4/IPv6 privacy");
    await docker(["rm", "-f", nginxName]);
    secured.settings.security.adminHost.allowCidrs = ["192.0.2.0/24"];
    await startSecurity(secured);
    const forbiddenAdmin = await curl(["-k", "--resolve", "admin.test:18443:127.0.0.1", "-o", "/dev/null", "-w", "%{http_code}", "https://admin.test:18443/"]);
    expect(forbiddenAdmin.stdout).toBe("403");
    console.log("ADMIN ALLOWLIST PASS: disallowed address gets 403");
    await docker(["rm", "-f", nginxName]);
    secured.settings.security.adminHost.allowCidrs = [];
    secured.settings.security.adminHost.clientCaCertificateId = 4;
    secured.settings.security.proxyProtocolIn = true;
    await startSecurity(secured);
    const proxyInput = await curl(["--haproxy-protocol", "-H", "Host: csp.test", "http://127.0.0.1:18080/"]);
    expect(proxyInput.stdout).toBe("npc-integration-upstream\n");
    const adminMtls = await curl(["--haproxy-protocol", "-k", "--resolve", "admin.test:18443:127.0.0.1", "-o", "/dev/null", "-w", "%{http_code}", "https://admin.test:18443/"]);
    expect(["400", "496"]).toContain(adminMtls.stdout);
    console.log("PROXY INPUT / ADMIN MTLS PASS: shared TCP listeners accept PROXY headers; admin without client certificate denied");
    if (mmdb) {
      const observed = await curl(["--haproxy-protocol", "-H", "Host: forward.test", "-H", "Authorization: allow", "--haproxy-clientip", "8.8.8.8", "http://127.0.0.1:18080/country"]);
      const country = CountryCode.parse(observed.stdout);
      expect(country).toMatch(/^[A-Z]{2}$/);
      await docker(["rm", "-f", nginxName]);
      secured.settings.security.proxyProtocolIn = false;
      secured.proxyHosts.push(...(["deny", "allow", "off"] as const).map((mode, index) => ({ ...structuredClone(base), id: 10 + index,
        domainNames: [`geo-${mode}.test`], geoMode: mode, geoCountries: CountryCodes.parse([mode === "allow" ? country === "TW" ? "US" : "TW" : country]) })));
      await startSecurity(secured);
      expect(await status("geo-deny.test", "/", ["-H", "X-Forwarded-For: 8.8.8.8"])).toBe("403");
      expect(await status("geo-allow.test", "/", ["-H", "X-Forwarded-For: 8.8.8.8"])).toBe("403");
      expect(await status("geo-off.test", "/", ["-H", "X-Forwarded-For: 8.8.8.8"])).toBe("200");
      console.log(`GEOIP PASS: country ${country}; deny 403 / other-country allow 403 / off 200`);
    }
  } catch (error) {
    console.log((await docker(["logs", nginxName], true)).stdout);
    console.log((await docker(["logs", nginxName], true)).stderr);
    throw error;
  } finally {
    await docker(["rm", "-f", nginxName], true);
    await docker(["rm", "-f", upstreamName], true);
    f.cleanup();
  }
}, 240000);
