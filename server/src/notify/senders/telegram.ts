import { z } from "@npc/shared";
import type { TelegramConfig } from "@npc/shared";
import type { Fetch } from "../../security/common";
import type { NotifyClock } from "../common";
import { DeliveryError, delay } from "../common";
import type { Rendered } from "../render";

const Reply = z.object({ ok: z.boolean(), parameters: z.object({ retry_after: z.number().int().min(0).max(86400).optional() }).optional() });
export function telegramChunks(html: string): string[] {
  const tokens = html.match(/<b>|<\/b>|<code>|<\/code>|<a href="[^"]*">|<\/a>|&amp;|&lt;|&gt;|&quot;|&#39;|[\s\S]/gu) ?? [];
  const stack: { open: string; close: string }[] = [];
  const chunks: string[] = []; let current = "";
  for (const token of tokens) {
    const opening = token === "<b>" ? "b" : token === "<code>" ? "code" : token.startsWith('<a href="') ? "a" : null;
    const closing = /^<\//.test(token);
    const extraClose = opening ? `</${opening}>` : "";
    const suffix = stack.map((tag) => tag.close).reverse().join("");
    if (current.length + token.length + suffix.length + extraClose.length > 4096) {
      chunks.push(current + suffix); current = stack.map((tag) => tag.open).join("");
    }
    current += token;
    if (opening) stack.push({ open: token, close: extraClose });
    else if (closing) stack.pop();
  }
  if (current) chunks.push(current + stack.map((tag) => tag.close).reverse().join(""));
  return chunks;
}
async function reply(response: Response): Promise<z.infer<typeof Reply>> {
  const reader = response.body?.getReader(); const chunks: Uint8Array[] = []; let length = 0;
  try {
    if (reader) for (;;) {
      const chunk = await reader.read(); if (chunk.done) break;
      length += chunk.value.length;
      if (length > 65536) { await reader.cancel(); throw new DeliveryError("Invalid Telegram response"); }
      chunks.push(chunk.value);
    }
    return Reply.parse(JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown);
  } finally { reader?.releaseLock(); }
}
export function createTelegramSender(deps: { fetch: Fetch; clock: NotifyClock }) {
  const chats = new Map<string, { recent: number[]; blockedUntil: number; tail: Promise<void> }>();
  return async (config: TelegramConfig, secret: string | null, message: Rendered, signal: AbortSignal): Promise<void> => {
    if (!secret) throw new DeliveryError("Telegram credentials required");
    let state = chats.get(config.chatId);
    if (!state) { state = { recent: [], blockedUntil: 0, tail: Promise.resolve() }; chats.set(config.chatId, state); }
    const previous = state.tail; let release = () => {};
    state.tail = new Promise<void>((resolve) => { release = resolve; });
    await previous;
    try {
      for (const text of telegramChunks(message.html)) {
        signal.throwIfAborted();
        const now = deps.clock.now().getTime();
        state.recent = state.recent.filter((at) => at > now - 60000);
        const last = state.recent.at(-1);
        const group = config.chatId.startsWith("-") && state.recent.length >= 20 ? (state.recent[0] ?? now) + 60000 : 0;
        const at = Math.max(last === undefined ? 0 : last + 1000, group, state.blockedUntil);
        if (at > now) await delay(deps.clock, at - now, signal);
        state.recent.push(deps.clock.now().getTime());
        const timeout = AbortSignal.any([signal, AbortSignal.timeout(20000)]);
        let response: Response; let result: z.infer<typeof Reply>;
        try {
          response = await deps.fetch(`https://api.telegram.org/bot${secret}/sendMessage`, { method: "POST", redirect: "error", signal: timeout,
            headers: { "Content-Type": "application/json" }, body: JSON.stringify({ chat_id: config.chatId, text, parse_mode: "HTML",
              ...(config.threadId === null ? {} : { message_thread_id: config.threadId }), disable_web_page_preview: true }) });
          result = await reply(response);
        } catch { throw new DeliveryError("Telegram request failed"); }
        if (response.status === 429) {
          const retry = (result.parameters?.retry_after ?? 60) * 1000;
          state.blockedUntil = deps.clock.now().getTime() + retry;
          throw new DeliveryError("Telegram rate limited", retry);
        }
        if (!response.ok || !result.ok) throw new DeliveryError("Telegram rejected the message");
      }
    } finally { release(); }
  };
}
