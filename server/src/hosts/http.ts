import { ApiErrorCodeSchema, ApiErrorSchema, z } from "@npc/shared";
import type { Context } from "hono";
import type { ContentfulStatusCode } from "hono/utils/http-status";
import { query } from "../auth";

export class ApiError extends Error {
  constructor(readonly status: ContentfulStatusCode, readonly code: `${z.infer<typeof ApiErrorCodeSchema>}`, message: string,
    readonly details?: z.infer<typeof ApiErrorSchema>["error"]["details"]) { super(message); }
}
export function validationIssues(error: z.ZodError) {
  return error.issues.slice(0, 100).map((issue) => ({ code: issue.code,
    path: issue.path.map((part) => typeof part === "number" ? part : String(part).slice(0, 100)), message: "Invalid value" }));
}
export async function jsonBody(c: Context, limit = 8 * 1024 * 1024): Promise<unknown> {
  query(c, z.strictObject({}));
  if (!/^application\/json(?:\s*;|$)/i.test(c.req.header("Content-Type") ?? "")) throw new ApiError(400, "validation", "Expected JSON body");
  const reader = c.req.raw.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    if (reader) for (;;) {
      const chunk = await reader.read();
      if (chunk.done) break;
      size += chunk.value.length;
      if (size > limit) { await reader.cancel(); throw new ApiError(400, "validation", "Request body too large"); }
      chunks.push(chunk.value);
    }
  } finally { reader?.releaseLock(); }
  try { return JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown; }
  catch { throw new ApiError(400, "validation", "Invalid JSON"); }
}

export function engineActor(actor: import("../auth").Principal): import("../nginx/engine").Principal {
  return { kind: actor.kind, role: actor.role, label: actor.label,
    ...(actor.userId === undefined ? {} : { userId: actor.userId }),
    ...(actor.tokenScopes === undefined ? {} : { tokenScopes: actor.tokenScopes }) };
}
