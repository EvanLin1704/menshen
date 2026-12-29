import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { createServer } from "node:net";

const [mode, out] = process.argv.slice(2);
const record = (file, value) => appendFileSync(`${out}/${file}.jsonl`, JSON.stringify({ at: new Date().toISOString(), ...value }) + "\n");

if (mode === "web") Bun.serve({ hostname: "0.0.0.0", port: 8080, fetch: (request) => {
  record("probe", { path: new URL(request.url).pathname, host: request.headers.get("host"), agent: request.headers.get("user-agent") });
  return new Response("ok");
} });
if (mode === "tcp") createServer((socket) => { socket.on("error", () => {}); }).listen(5432, "0.0.0.0");
if (mode === "receiver") {
  const tls = { key: readFileSync("/certs/leaf-key.pem", "utf8"), cert: readFileSync("/certs/leaf.pem", "utf8") };
  Bun.serve({ hostname: "0.0.0.0", port: 8080, fetch: () => new Response("body", { status: existsSync(`${out}/broken`) ? 503 : 200 }) });
  Bun.serve({ hostname: "0.0.0.0", port: 443, tls, async fetch(request) {
    if (request.method !== "POST") return new Response("ok");
    record("telegram", { path: new URL(request.url).pathname.replace(/^\/bot[^/]+/, "/bot…"), body: await request.json() });
    return Response.json({ ok: true, result: {} });
  } });
  Bun.listen({ hostname: "0.0.0.0", port: 465, tls, socket: {
    open(socket) { socket.data = { buffer: "", body: false, to: [] }; socket.write("220 receiver ESMTP\r\n"); },
    data(socket, chunk) {
      const state = socket.data; state.buffer += Buffer.from(chunk).toString("utf8");
      for (;;) {
        const mark = state.body ? "\r\n.\r\n" : "\r\n", end = state.buffer.indexOf(mark);
        if (end < 0) return;
        const text = state.buffer.slice(0, end); state.buffer = state.buffer.slice(end + mark.length);
        if (state.body) { record("mail", { to: state.to, message: text }); state.body = false; state.to = []; socket.write("250 queued\r\n"); continue; }
        const verb = text.split(" ")[0].toUpperCase();
        if (verb === "EHLO") socket.write("250-receiver\r\n250 8BITMIME\r\n");
        else if (verb === "RCPT") { state.to.push(text.slice(8)); socket.write("250 OK\r\n"); }
        else if (verb === "DATA") { state.body = true; socket.write("354 go\r\n"); }
        else if (verb === "QUIT") { socket.write("221 bye\r\n"); socket.end(); }
        else socket.write("250 OK\r\n");
      }
    },
  } });
}
if (mode === "messages") {
  const lines = (file) => existsSync(`${out}/${file}.jsonl`) ? readFileSync(`${out}/${file}.jsonl`, "utf8").trim().split("\n").map((line) => JSON.parse(line)) : [];
  const word = (value) => value.replace(/=\?UTF-8\?(B|Q)\?(.*?)\?=\s*/gi, (_, kind, text) => kind.toUpperCase() === "B" ? Buffer.from(text, "base64").toString("latin1")
    : text.replaceAll("_", " ").replace(/=([0-9A-F]{2})/gi, (__, hex) => String.fromCharCode(Number.parseInt(hex, 16))));
  for (const item of lines("telegram")) console.log(["telegram", item.at, item.body.text.replace(/<[^>]+>/g, "").replaceAll("\n", " | ")].join("\t"));
  for (const item of lines("mail")) {
    const subject = /^Subject: ((?:.*)(?:\r\n[ \t].*)*)/m.exec(item.message)?.[1] ?? "";
    console.log(["mail", item.at, Buffer.from(word(subject.replaceAll("\r\n", "")), "latin1").toString("utf8"), item.to.join(",")].join("\t"));
  }
}
