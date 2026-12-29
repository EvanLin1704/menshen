export class BodyTooLargeError extends Error {}

export async function readBoundedText(message: Request | Response, cap = 65536): Promise<string> {
  const reader = message.body?.getReader();
  if (!reader) throw new Error("Empty response body");
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    const length = message.headers.get("content-length");
    if (length !== null && Number(length) > cap) throw new BodyTooLargeError("Body is too large");
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > cap) throw new BodyTooLargeError("Body is too large");
      chunks.push(value);
    }
    return Buffer.concat(chunks).toString("utf8");
  } finally { await reader.cancel(); }
}
