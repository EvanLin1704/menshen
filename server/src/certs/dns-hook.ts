import { randomBytes, timingSafeEqual } from "node:crypto";
import { Hono } from "hono";
import { DomainNames } from "@npc/shared";
import { startAdminServer } from "../adapters/serve";
import type { ServerAdapter } from "../adapters/serve";
import { BodyTooLargeError, readBoundedText } from "./bounded-body";
import { ChallengeSchema, CloudflareError } from "./cloudflare";
import type { CloudflareClient } from "./cloudflare";
import { redactOutput } from "./redact";

export function startDnsHook(domains: readonly string[], cloudflare: CloudflareClient, serve: ServerAdapter = { startAdminServer }) {
  const allowed = new Set(DomainNames.parse([...domains]).map((domain) => `_acme-challenge.${domain.replace(/^\*\./, "")}.`));
  const username = randomBytes(32).toString("base64url");
  const password = randomBytes(32).toString("base64url");
  const authorization = Buffer.from(`Basic ${Buffer.from(`${username}:${password}`).toString("base64")}`);
  const records = new Map<string, { zoneId: string; recordId: string }>();
  let tail: Promise<unknown> = Promise.resolve();
  let stopping = false;
  const serial = <T>(operation: () => Promise<T>): Promise<T> => {
    const result = tail.then(operation);
    tail = result.catch(() => undefined);
    return result;
  };
  const app = new Hono();
  app.all("*", async (c) => {
    if (c.req.path !== "/present" && c.req.path !== "/cleanup") return c.text("Not found", 404);
    if (c.req.method !== "POST") return c.text("Method not allowed", 405);
    const auth = Buffer.from(c.req.header("Authorization") ?? "");
    if (auth.length !== authorization.length || !timingSafeEqual(auth, authorization)) {
      return c.text("Unauthorized", 401, { "WWW-Authenticate": "Basic" });
    }
    if (c.req.header("Content-Type")?.split(";")[0]?.trim().toLowerCase() !== "application/json") return c.text("Use application/json", 400);
    let challenge;
    try {
      challenge = ChallengeSchema.parse(JSON.parse(await readBoundedText(c.req.raw, 4096)) as unknown);
      if (!allowed.has(challenge.fqdn)) return c.text("Invalid challenge", 400);
    } catch (error) { return c.text("Invalid challenge body", error instanceof BodyTooLargeError ? 413 : 400); }
    const { fqdn, value } = challenge;
    try {
      await serial(async () => {
        if (stopping) throw new Error("Hook stopped");
        const key = `${fqdn}:${value}`;
        if (c.req.path === "/present") {
          if (!records.has(key)) records.set(key, await cloudflare.present(fqdn, value));
        } else {
          const record = records.get(key);
          if (record) { await cloudflare.remove(record.zoneId, record.recordId); records.delete(key); }
        }
      });
      return c.text("ok");
    } catch (error) {
      return c.text(error instanceof CloudflareError ? redactOutput(error.message, password).slice(0, 256) : "DNS challenge failed", 500);
    }
  });
  const listener = serve.startAdminServer(app, { hostname: "127.0.0.1", port: 0 });
  let stopped: Promise<void> | undefined;
  return { endpoint: `http://127.0.0.1:${listener.port}`, username, password,
    stop(): Promise<void> {
      stopping = true;
      stopped ??= (async () => {
        try { await listener.stop(); }
        finally {
          await tail;
          for (const [key, record] of records) {
            try { await cloudflare.remove(record.zoneId, record.recordId); records.delete(key); }
            catch { }
          }
        }
      })();
      return stopped;
    },
  };
}
