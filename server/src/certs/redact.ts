export function redactOutput(output: string, ...secrets: (string | undefined)[]): string {
  const variants = [...new Set(secrets.filter((secret) => !!secret).flatMap((secret) =>
    secret ? [secret, JSON.stringify(secret).slice(1, -1), encodeURIComponent(secret)] : []))]
    .sort((left, right) => right.length - left.length);
  let safe = output;
  for (const variant of variants) safe = safe.replaceAll(variant, "[REDACTED]");
  for (const variant of variants) {
    for (let length = variant.length - 1; length > 0; length--) {
      if (safe.endsWith(variant.slice(0, length))) {
        safe = safe.slice(0, -length) + "[REDACTED]";
        break;
      }
    }
  }
  return safe.slice(0, 65536);
}
