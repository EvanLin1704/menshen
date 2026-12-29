import { afterAll, expect, test } from "bun:test";
import { join } from "node:path";
import { createServer } from "node:net";
import type { AddressInfo, Server, Socket } from "node:net";
import { createServer as createTlsServer } from "node:tls";
import { createHealthProbe, healthError } from "./probe";
import type { HealthTarget } from "./probe";

const seen: { path: string; host: string | null; agent: string | null; method: string }[] = [];
let closed = 0;
const web: Bun.Server<undefined> = Bun.serve({ port: 0, hostname: "127.0.0.1", fetch(request): Response | Promise<Response> {
  const { pathname, search } = new URL(request.url);
  seen.push({ path: pathname + search, host: request.headers.get("host"), agent: request.headers.get("user-agent"), method: request.method });
  if (pathname === "/moved") return new Response(null, { status: 302, headers: { Location: `http://127.0.0.1:${web.port}/followed` } });
  if (pathname === "/endless") return new Response(new ReadableStream({ async pull(controller) { controller.enqueue(new Uint8Array(65536)); await Bun.sleep(1); }, cancel() { closed++; } }));
  if (pathname === "/hang") return new Promise<Response>(() => {});
  return new Response("body", { status: Number(pathname.slice(1)) || 200 });
} });
const servers: Server[] = [];
const listen = (handler: (socket: Socket) => void): Promise<number> => new Promise((resolve) => {
  const server = createServer(handler).listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
  servers.push(server);
});
afterAll(async () => { await web.stop(true); for (const server of servers) server.close(); });

const probe = createHealthProbe({ timeoutMs: 300, holdMs: 60 }), signal = new AbortController().signal;
const http = (path: string, port = web.port!, scheme: "http" | "https" = "http"): HealthTarget => ({ kind: "proxy", id: 1, name: "shop.example", scheme, address: "127.0.0.1", port, path, hostHeader: "shop.example", serverName: null });
const tcp = (port: number, address = "127.0.0.1"): HealthTarget => ({ kind: "stream", id: 1, name: "3306", address, port });
const closedPort = async () => { const port = await listen(() => {}); await new Promise((resolve) => servers.pop()!.close(resolve)); return port; };

test("any answer below 500 is healthy, a server error is not, and the status is reported", async () => {
  for (const status of [200, 204, 401, 403, 404, 429]) expect(await probe(http(`/${status}`), signal)).toEqual({ error: null, httpStatus: status });
  for (const status of [500, 502, 503]) expect(await probe(http(`/${status}`), signal)).toEqual({ error: "http_status", httpStatus: status });
});

test("the request is a GET with the site's host name, and redirects are not followed", async () => {
  seen.length = 0;
  expect(await probe(http("/moved?x=1"), signal)).toEqual({ error: null, httpStatus: 302 });
  expect(seen).toEqual([{ path: "/moved?x=1", host: "shop.example", agent: "Menshen-HealthCheck", method: "GET" }]);
});

test("the path cannot change the destination, and a name that does not exist is reported as such", async () => {
  seen.length = 0;
  for (const path of ["//evil.test/", "/@evil.test/", "/:81/x?a=b@c"]) expect(await probe(http(path), signal)).toEqual({ error: null, httpStatus: 200 });
  expect(seen.map((request) => [request.host, request.path])).toEqual([["shop.example", "//evil.test/"], ["shop.example", "/@evil.test/"], ["shop.example", "/:81/x?a=b@c"]]);
  for (const address of ["app.1", "xn--a", "missing.invalid"]) expect(await createHealthProbe()({ ...http("/"), address }, signal)).toEqual({ error: "name_not_found", httpStatus: null });
});

test("a web server that hangs, refuses, hangs up or cannot be found is reported with its reason", async () => {
  expect(await probe(http("/hang"), signal)).toEqual({ error: "timeout", httpStatus: null });
  expect(await probe(http("/", await closedPort()), signal)).toEqual({ error: "refused", httpStatus: null });
  expect(await probe(http("/", await listen((socket) => { socket.destroy(); })), signal)).toEqual({ error: "closed", httpStatus: null });
  expect(await probe(http("/", web.port, "https"), signal)).toEqual({ error: "tls", httpStatus: null });
});

test("only the status is read: an endless answer is cut off", async () => {
  expect(await probe(http("/endless"), signal)).toEqual({ error: null, httpStatus: 200 });
  for (let i = 0; i < 100 && closed === 0; i++) await Bun.sleep(10);
  expect(closed).toBe(1);
});

test("an HTTPS upstream with an untrusted certificate is healthy, by address and by name", async () => {
  const fixtures = join(import.meta.dir, "../notify/senders/fixtures"), names: (string | false | null)[] = [];
  const secure = createTlsServer({ key: await Bun.file(join(fixtures, "smtp-server-key.pem")).text(), cert: await Bun.file(join(fixtures, "smtp-server.pem")).text() }, (socket) => {
    names.push(socket.servername); socket.on("error", () => {}); socket.once("data", () => socket.end("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"));
  });
  servers.push(secure); await new Promise<void>((resolve) => { secure.listen(0, "127.0.0.1", resolve); });
  const port = (secure.address() as AddressInfo).port;
  expect(await probe(http("/", port, "https"), signal)).toEqual({ error: null, httpStatus: 200 });
  expect(await probe({ ...http("/", port, "https"), kind: "proxy", serverName: "nas.local" } as HealthTarget, signal)).toEqual({ error: null, httpStatus: 200 });
  expect(names.map((name) => name || null)).toEqual([null, "nas.local"]);
});

test("an outbound proxy in the environment is not used for upstreams", async () => {
  const script = `import { createHealthProbe } from ${JSON.stringify(join(import.meta.dir, "probe.ts"))};
    console.log(JSON.stringify(await createHealthProbe()({ kind: "proxy", id: 1, name: "x", scheme: "http", address: "127.0.0.1", port: ${web.port}, path: "/204", hostHeader: null, serverName: null }, new AbortController().signal)));`;
  const dead = `http://127.0.0.1:${await closedPort()}`, child = Bun.spawn([process.execPath, "-e", script], { env: { HTTP_PROXY: dead, http_proxy: dead, HTTPS_PROXY: dead }, stdout: "pipe" });
  expect(JSON.parse(await new Response(child.stdout).text())).toEqual({ error: null, httpStatus: 204 });
});

test("answers that are not HTTP, or carry an impossible status, are failures without a status", async () => {
  const answering = (text: string) => listen((socket) => { socket.on("error", () => {}); socket.once("data", () => socket.end(text)); });
  for (const text of ["HTTP/1.1 099 Odd\r\nContent-Length: 0\r\n\r\n", "HTTP/1.1 000 Odd\r\nContent-Length: 0\r\n\r\n", "SSH-2.0-OpenSSH_9.6\r\n", `HTTP/1.1 200 OK\r\nX: ${"a".repeat(2_000_000)}\r\n\r\n`]) {
    const result = await probe(http("/", await answering(text)), signal);
    expect([text.slice(0, 16), result.error === null, result.httpStatus]).toEqual([text.slice(0, 16), false, null]);
  }
});

test("a TCP service is healthy when it stays connected or speaks first", async () => {
  expect(await probe(tcp(await listen(() => {})), signal)).toEqual({ error: null, httpStatus: null });
  expect(await probe(tcp(await listen((socket) => { socket.on("error", () => {}); socket.end("SSH-2.0-test\r\n"); })), signal)).toEqual({ error: null, httpStatus: null });
});

test("a TCP port that refuses, or accepts and hangs up without a word, is down", async () => {
  expect(await probe(tcp(await closedPort()), signal)).toEqual({ error: "refused", httpStatus: null });
  expect(await probe(tcp(await listen((socket) => { socket.end(); })), signal)).toEqual({ error: "closed", httpStatus: null });
  expect(await probe(tcp(await listen((socket) => { socket.resetAndDestroy(); })), signal)).toEqual({ error: "closed", httpStatus: null });
});

test("stopping ends checks in flight", async () => {
  const abort = new AbortController(), slow = createHealthProbe({ timeoutMs: 5000, holdMs: 5000 }), started = performance.now();
  const checks = Promise.all([slow(http("/hang"), abort.signal), slow(tcp(web.port!), abort.signal)]);
  setTimeout(() => abort.abort(), 20);
  expect((await checks).map((result) => result.error)).toEqual(["other", "other"]);
  expect(performance.now() - started).toBeLessThan(2000);
  expect((await slow(tcp(web.port!), abort.signal)).error).toBe("other");
});

test("system error codes map to reasons and unknown ones stay generic", () => {
  const coded = (code: string) => healthError(Object.assign(new Error("x"), { code }));
  expect(["ENOTFOUND", "EAI_AGAIN", "EHOSTUNREACH", "ENETUNREACH", "ETIMEDOUT", "EPROTO", "ERR_SSL_WRONG_VERSION_NUMBER", "ESOMETHING"].map(coded))
    .toEqual(["name_not_found", "name_not_found", "unreachable", "unreachable", "timeout", "tls", "tls", "other"]);
  expect(healthError("text")).toBe("other");
});
