import { expect, test } from "bun:test";
import { join } from "node:path";
import nodemailer from "nodemailer";
import { createEmailSender } from "./email";
import { DeliveryError } from "../common";
import type { EmailConfig } from "@npc/shared";

const fixtures = join(import.meta.dir, "fixtures");
const ca = await Bun.file(join(fixtures, "smtp-ca.pem")).text();
const tls = { key: await Bun.file(join(fixtures, "smtp-server-key.pem")).text(), cert: await Bun.file(join(fixtures, "smtp-server.pem")).text() };

interface Session { buffer: string; inData: boolean; ehlo: string | null; auth: string | null; loginUser: string | null; from: string | null; rcpt: string[]; data: string; quit: boolean }
function smtpServer() {
  const sessions: Session[] = [];
  const listener = Bun.listen<Session>({
    hostname: "localhost", port: 0, tls,
    socket: {
      open(socket) {
        socket.data = { buffer: "", inData: false, ehlo: null, auth: null, loginUser: null, from: null, rcpt: [], data: "", quit: false };
        sessions.push(socket.data);
        socket.write("220 localhost ESMTP npc-test\r\n");
      },
      data(socket, chunk) {
        const state = socket.data;
        state.buffer += Buffer.from(chunk).toString("utf8");
        for (;;) {
          if (state.inData) {
            const end = state.buffer.indexOf("\r\n.\r\n");
            if (end < 0) return;
            state.data = state.buffer.slice(0, end); state.buffer = state.buffer.slice(end + 5); state.inData = false;
            socket.write("250 2.0.0 queued as npc-test\r\n"); continue;
          }
          const nl = state.buffer.indexOf("\r\n");
          if (nl < 0) return;
          const line = state.buffer.slice(0, nl); state.buffer = state.buffer.slice(nl + 2);
          const verb = line.split(" ")[0]?.toUpperCase() ?? "";
          if (state.loginUser === "?") { state.loginUser = Buffer.from(line, "base64").toString("utf8"); socket.write("334 UGFzc3dvcmQ6\r\n"); continue; }
          if (state.loginUser !== null && state.auth === null) { state.auth = `${state.loginUser}\n${Buffer.from(line, "base64").toString("utf8")}`; socket.write("235 2.7.0 Authentication successful\r\n"); continue; }
          if (verb === "EHLO" || verb === "HELO") { state.ehlo = line.slice(5); socket.write("250-localhost\r\n250-AUTH PLAIN LOGIN\r\n250-8BITMIME\r\n250 SIZE 1048576\r\n"); }
          else if (verb === "AUTH" && /^AUTH PLAIN /i.test(line)) { const [, user, pass] = Buffer.from(line.slice(11), "base64").toString("utf8").split("\0"); state.auth = `${user}\n${pass}`; socket.write("235 2.7.0 Authentication successful\r\n"); }
          else if (verb === "AUTH" && /^AUTH LOGIN/i.test(line)) { state.loginUser = "?"; socket.write("334 VXNlcm5hbWU6\r\n"); }
          else if (verb === "MAIL") { state.from = line.replace(/^MAIL FROM:/i, "").trim(); socket.write("250 2.1.0 OK\r\n"); }
          else if (verb === "RCPT") { state.rcpt.push(line.replace(/^RCPT TO:/i, "").trim()); socket.write("250 2.1.5 OK\r\n"); }
          else if (verb === "DATA") { state.inData = true; socket.write("354 End data with <CR><LF>.<CR><LF>\r\n"); }
          else if (verb === "QUIT") { state.quit = true; socket.write("221 2.0.0 Bye\r\n"); socket.end(); }
          else if (verb === "RSET" || verb === "NOOP") socket.write("250 2.0.0 OK\r\n");
          else socket.write("502 5.5.2 Command not implemented\r\n");
        }
      },
      error() { },
    },
  });
  return { port: listener.port, sessions, stop: () => listener.stop(true) };
}
const config = (port: number): EmailConfig => ({ host: "localhost", port, security: "tls", username: "operator", from: "npc@example.test",
  recipients: { critical: ["sec@example.test"], high: ["ops@example.test", "sec@example.test"], medium: [], low: [] } });
const rendered = { subject: "npc: CVE-2026-0001 in nginx (high)", text: "Advisory CVE-2026-0001 affects nginx 1.30.6.\nFix: 1.30.7", html: "Advisory <b>CVE-2026-0001</b> affects nginx 1.30.6.\nFix: 1.30.7" };

test("the real transport delivers over implicit TLS to a server signed by a trusted CA: EHLO, AUTH, envelope, headers, body", async () => {
  const server = smtpServer();
  try {
    const send = createEmailSender((options) => nodemailer.createTransport({ ...options, tls: { ...options.tls, ca: [ca] } }));
    await send(config(server.port), "s3cret-password", "high", rendered, new AbortController().signal);
    const [session] = server.sessions;
    expect(server.sessions).toHaveLength(1);
    expect(session?.ehlo).toBeTruthy();
    expect(session?.auth).toBe("operator\ns3cret-password");
    expect(session?.from).toBe("<npc@example.test>");
    expect(session?.rcpt).toEqual(["<ops@example.test>", "<sec@example.test>"]);
    expect(session?.data).toContain("Subject: npc: CVE-2026-0001 in nginx (high)");
    expect(session?.data).toContain("From: npc@example.test");
    expect(session?.data).toContain("To: ops@example.test, sec@example.test");
    expect(session?.data).toContain("Advisory CVE-2026-0001 affects nginx 1.30.6.");
    expect(session?.data).toContain("<b>CVE-2026-0001</b>");
  } finally { server.stop(); }
});

test("a server certificate outside the system trust store is refused (rejectUnauthorized stays on) and nothing is authenticated", async () => {
  const server = smtpServer();
  try {
    const send = createEmailSender();
    const error = await send(config(server.port), "s3cret-password", "critical", rendered, new AbortController().signal).catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(DeliveryError);
    expect(server.sessions.every((session) => session.auth === null && session.data === "")).toBe(true);
  } finally { server.stop(); }
});

test("without credentials for a username-bearing config the sender refuses before connecting", async () => {
  const server = smtpServer();
  try {
    const send = createEmailSender((options) => nodemailer.createTransport({ ...options, tls: { ...options.tls, ca: [ca] } }));
    const error = await send(config(server.port), null, "high", rendered, new AbortController().signal).catch((cause: unknown) => cause);
    expect(error).toBeInstanceOf(DeliveryError);
    expect(server.sessions).toHaveLength(0);
  } finally { server.stop(); }
});
