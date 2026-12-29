import { Socket } from "node:net";
import nodemailer from "nodemailer";
import type { SendMailOptions } from "nodemailer";
import type SMTPTransport from "nodemailer/lib/smtp-transport";
import { z } from "@npc/shared";
import type { EmailConfig, Severity } from "@npc/shared";
import { abortable, DeliveryError } from "../common";
import type { Rendered } from "../render";

export interface EmailTransport { sendMail(message: SendMailOptions): Promise<unknown>; close(): void }
export type TransportFactory = (options: SMTPTransport.Options) => EmailTransport;
export function severityRecipients(config: EmailConfig, severity: Severity): string[] {
  switch (severity) {
    case "critical": return config.recipients.critical;
    case "high": return config.recipients.high;
    case "medium": return config.recipients.medium;
    case "low": return config.recipients.low;
  }
}
export function createEmailSender(factory: TransportFactory = (options) => nodemailer.createTransport(options)) {
  return async (config: EmailConfig, secret: string | null, severity: Severity, message: Rendered, signal: AbortSignal): Promise<void> => {
    const list = severityRecipients(config, severity);
    const recipients = list.length ? list : config.recipients.critical;
    if (!recipients.length) throw new DeliveryError("No email recipients for this severity");
    if (config.username !== null && !secret) throw new DeliveryError("SMTP credentials required");
    const socket = new Socket();
    const transport = factory({ host: config.host, port: config.port, secure: config.security === "tls", requireTLS: config.security === "starttls",
      tls: { minVersion: "TLSv1.2", rejectUnauthorized: true, servername: config.host },
      ...(config.username === null ? {} : { auth: { user: config.username, pass: secret ?? "" } }),
      connectionTimeout: 20000, greetingTimeout: 20000, socketTimeout: 20000, dnsTimeout: 20000,
      socket, logger: false, debug: false, disableFileAccess: true, disableUrlAccess: true });
    const deadline = AbortSignal.any([signal, AbortSignal.timeout(20000)]);
    const close = () => { socket.destroy(); transport.close(); };
    deadline.addEventListener("abort", close, { once: true });
    try {
      deadline.throwIfAborted();
      const result = await abortable(transport.sendMail({ from: config.from, to: recipients, subject: message.subject,
        text: message.text, html: `<div style="font:14px sans-serif;color:#222"><table style="border-collapse:collapse;width:100%"><tr><td style="padding:16px">${message.html.replaceAll("\n", "<br>")}</td></tr></table></div>` }), deadline);
      const outcome = z.object({ rejected: z.array(z.unknown()) }).safeParse(result);
      if (outcome.success && outcome.data.rejected.length) throw new DeliveryError("SMTP rejected a recipient");
    } catch { throw new DeliveryError("SMTP delivery failed"); }
    finally { deadline.removeEventListener("abort", close); close(); }
  };
}
