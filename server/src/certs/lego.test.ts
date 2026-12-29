import { expect, test } from "bun:test";
import { join } from "node:path";
import type { Hono } from "hono";
import { createLegoRunner, issueArgs, renewArgs, redactOutput } from "./lego";
import { acme, setupFixture, result, admin } from "./testing/fixture";

test("lego v5.6.0 issue and renew argv are byte-exact for HTTP, DNS, profile and key types", () => {
  const f = setupFixture();
  try {
    const settings = { ...f.settings.read(), email: "acme@example.test" };
    const input = { certificate: acme, settings };
    const expected = ["run", "--accept-tos", "--email", "acme@example.test", "--server", "https://acme-v02.api.letsencrypt.org/directory",
      "--path", "/data/acme", "--key-type", "EC256", "--http", "--http.webroot", "/data/acme/webroot", "-d", "example.test", "-d", "www.example.test"];
    expect(issueArgs(input)).toEqual(expected);
    expect(renewArgs(input)).toEqual([...expected, "--renew-days", "30", "--no-random-sleep"]);
    expect(renewArgs(input, true)).toEqual([...expected, "--renew-days", "30", "--no-random-sleep", "--renew-force"]);
    expect(issueArgs({ settings: { ...settings, profile: "shortlived" }, certificate: { ...acme, challenge: "dns-01", dnsCredentialId: 2, keyType: "rsa4096" } }))
      .toEqual(["run", "--accept-tos", "--email", "acme@example.test", "--server", settings.directoryUrl, "--path", "/data/acme", "--key-type", "RSA4096",
        "--profile", "shortlived", "--dns", "httpreq", "--dns.propagation.wait", "30s", "-d", "example.test", "-d", "www.example.test"]);
    expect(() => issueArgs({ ...input, certificate: { ...acme, domainNames: ["--bad;injection"] } })).toThrow();
  } finally { f.cleanup(); }
});

test("DNS runner stops the listener and removes leftover TXT records after success, nonzero exit and spawn errors", async () => {
  const f = setupFixture();
  try {
    for (const outcome of ["success", "nonzero", "throw"]) {
      let app: Hono | undefined;
      let stops = 0;
      let deletes = 0;
      const zoneId = "a".repeat(32); const recordId = "b".repeat(32);
      const token = "runner-private-token";
      const cloudflareFetch: typeof fetch = Object.assign((_input: string | URL | Request, options?: RequestInit) => {
        if (options?.method === "DELETE") deletes++;
        return Promise.resolve(Response.json({ success: true, errors: [], result: options?.method === "GET"
          ? [{ id: zoneId, name: "example.test" }] : { id: recordId } }));
      }, { preconnect: fetch.preconnect });
      const runner = createLegoRunner({ files: f.files, legoBinary: "/usr/local/bin/lego", dataDir: f.config.dataDir, cloudflareFetch,
        serve: { startAdminServer(application, bind) {
          expect(bind).toEqual({ hostname: "127.0.0.1", port: 0 }); app = application;
          return { port: 12345, stop() { stops++; return Promise.resolve(); } };
        } },
        spawn: { start() { throw new Error("Unexpected daemon"); }, async run(_argv, options) {
          if (!app) throw new Error("No hook");
          const auth = Buffer.from(`${options.env.HTTPREQ_USERNAME}:${options.env.HTTPREQ_PASSWORD}`).toString("base64");
          const response = await app.request("/present", { method: "POST", headers: { Authorization: `Basic ${auth}`, "Content-Type": "application/json" },
            body: JSON.stringify({ fqdn: "_acme-challenge.example.test.", value: "x".repeat(43) }) });
          expect(response.status).toBe(200);
          if (outcome === "throw") throw new Error(`child error ${token} ${options.env.HTTPREQ_PASSWORD}`);
          return { ...result, exitCode: outcome === "nonzero" ? 1 : 0, stderr: `${token} ${options.env.HTTPREQ_PASSWORD}` };
        } },
      });
      const operation = runner({ settings: { ...f.settings.read(), email: "acme@example.test" },
        certificate: { ...acme, challenge: "dns-01", dnsCredentialId: 1 }, dataDir: f.config.dataDir }, { token: () => token });
      if (outcome === "success") expect((await operation).stderr).toBe("[REDACTED] [REDACTED]");
      else await Promise.resolve(expect(operation).rejects.toThrow("[REDACTED] [REDACTED]"));
      expect(stops).toBe(1); expect(deletes).toBe(1);
    }
  } finally { f.cleanup(); }
});

test("runner builds an explicit env allow-list, decrypts at spawn, redacts output and errors, and enforces timeout", async () => {
  const f = setupFixture();
  const prior = process.env.CLOUDFLARE_DNS_API_TOKEN;
  process.env.CLOUDFLARE_DNS_API_TOKEN = "inherited-do-not-use";
  try {
    const token = "test-only-token";
    const credential = f.dns.create({ name: "Cloudflare", provider: "cloudflare", apiToken: token }, admin);
    let decrypted = 0;
    f.setBehavior(() => Promise.resolve({ ...result, stdout: `stdout ${token}`, stderr: `stderr ${token}` }));
    const settings = { ...f.settings.read(), email: "acme@example.test" };
    const http = await f.runLego({ certificate: acme, settings, dataDir: f.config.dataDir }, { token: () => { throw new Error("HTTP must not decrypt"); } });
    expect(http.exitCode).toBe(0);
    expect(f.calls[0]?.env).toEqual({});
    expect(f.calls[0]?.timeoutMs).toBe(600_000);
    const dns = await f.runLego({ certificate: { ...acme, challenge: "dns-01", dnsCredentialId: credential.id }, settings, dataDir: f.config.dataDir },
      { token: () => { decrypted++; return f.dns.token(credential.id); } });
    expect(decrypted).toBe(1);
    const env = f.calls[1]?.env;
    expect(env?.HTTPREQ_USERNAME).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(env?.HTTPREQ_PASSWORD).toMatch(/^[A-Za-z0-9_-]{43}$/);
    expect(env).toEqual({ HTTPREQ_ENDPOINT: "http://127.0.0.1:12345", HTTPREQ_USERNAME: env?.HTTPREQ_USERNAME ?? "",
      HTTPREQ_PASSWORD: env?.HTTPREQ_PASSWORD ?? "", HTTPREQ_HTTP_TIMEOUT: "60", LEGO_DISABLE_CNAME_SUPPORT: "true" });
    expect(JSON.stringify(env)).not.toContain(token);
    expect(f.hooks[0]?.stopped).toBe(true);
    expect(dns.stdout).toBe("stdout [REDACTED]");
    expect(dns.stderr).toBe("stderr [REDACTED]");
    expect(redactOutput("token-at-output-cap: test-only-tok", token)).toBe("token-at-output-cap: [REDACTED]");
    const quotedToken = 'quoted"token\\value';
    expect(redactOutput(JSON.stringify(quotedToken), quotedToken)).toBe('"[REDACTED]"');
    expect(redactOutput(encodeURIComponent(quotedToken), quotedToken)).toBe("[REDACTED]");
    expect(redactOutput(`both ${token} and hook-password`, token, "hook-password")).toBe("both [REDACTED] and [REDACTED]");
    expect(redactOutput("cut hook-pass", token, "hook-password")).toBe("cut [REDACTED]");
    expect(f.calls[1]?.argv.join(" ")).not.toContain(token);
    f.files.writeText(join(f.config.dataDir, "ca.pem"), "CA test data");
    await f.runLego({ certificate: acme, settings: { ...settings, caBundlePath: "/data/ca.pem" }, dataDir: f.config.dataDir });
    expect(f.calls[2]?.env).toEqual({ LEGO_CA_CERTIFICATES: join(f.config.dataDir, "ca.pem") });
    let password = "";
    f.setBehavior(() => {
      password = f.calls.at(-1)?.env.HTTPREQ_PASSWORD ?? "";
      return Promise.reject(new Error(`spawn failed ${token} ${password}`));
    });
    await Promise.resolve(expect(f.runLego({ certificate: { ...acme, challenge: "dns-01", dnsCredentialId: credential.id }, settings, dataDir: f.config.dataDir },
      { token: () => token })).rejects.toThrow("spawn failed [REDACTED] [REDACTED]"));
    expect(f.hooks.at(-1)?.stopped).toBe(true);
    expect(password).not.toBe(env?.HTTPREQ_PASSWORD);
    expect(f.calls.at(-1)?.env.HTTPREQ_USERNAME).not.toBe(env?.HTTPREQ_USERNAME);
    f.setBehavior(() => Promise.resolve({ ...result, stdout: f.calls.at(-1)?.env.HTTPREQ_PASSWORD ?? "", stderr: `bad ${token}` }));
    const safe = await f.runLego({ certificate: { ...acme, challenge: "dns-01", dnsCredentialId: credential.id },
      settings: { ...settings, caBundlePath: "/data/ca.pem" }, dataDir: f.config.dataDir }, { token: () => token });
    expect(safe.stdout).toBe("[REDACTED]");
    expect(f.calls.at(-1)?.env.LEGO_CA_CERTIFICATES).toBe(join(f.config.dataDir, "ca.pem"));
    f.setBehavior(() => Promise.resolve({ ...result, exitCode: 137, durationMs: 600_005 }));
    await Promise.resolve(expect(f.runLego({ certificate: acme, settings, dataDir: f.config.dataDir })).rejects.toThrow("10-minute timeout"));
  } finally {
    if (prior === undefined) delete process.env.CLOUDFLARE_DNS_API_TOKEN;
    else process.env.CLOUDFLARE_DNS_API_TOKEN = prior;
    f.cleanup();
  }
});
