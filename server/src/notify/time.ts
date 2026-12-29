import type { Channel } from "@npc/shared";

export const localZone = (): string => process.env.TZ || "UTC";
function parts(date: Date, zone: string) {
  const values = new Intl.DateTimeFormat("en-CA", { timeZone: zone, year: "numeric", month: "2-digit", day: "2-digit",
    hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }).formatToParts(date);
  const number = (key: string) => Number(values.find((item) => item.type === key)?.value);
  return { year: number("year"), month: number("month"), day: number("day"), hour: number("hour"), minute: number("minute"), second: number("second") };
}
function wallStamp(date: Date, zone: string) {
  const p = parts(date, zone); return Date.UTC(p.year, p.month - 1, p.day, p.hour, p.minute, p.second);
}
function instant(wall: number, zone: string): number {
  let candidate = wall; const tried: number[] = [];
  for (let i = 0; i < 5; i++) {
    const next = candidate + wall - wallStamp(new Date(candidate), zone);
    if (next === candidate) return candidate;
    if (tried.includes(next)) return Math.max(candidate, next);
    tried.push(candidate); candidate = next;
  }
  return candidate;
}
export function quietEnd(channel: Pick<Channel, "quietFrom" | "quietTo">, now: Date, zone = localZone()): Date | null {
  const { quietFrom: from, quietTo: to } = channel;
  if (from === null || to === null || from === to) return null;
  const p = parts(now, zone); const minute = p.hour * 60 + p.minute;
  const inside = from < to ? minute >= from && minute < to : minute >= from || minute < to;
  if (!inside) return null;
  const dayOffset = from > to && minute >= from ? 1 : 0;
  return new Date(instant(Date.UTC(p.year, p.month - 1, p.day + dayOffset, 0, to), zone));
}
function jitter(id: number, wall: number): number {
  let hash = id | 0;
  for (const char of String(wall)) hash = Math.imul(hash ^ char.charCodeAt(0), 16777619);
  return (hash >>> 0) % 900001;
}
export function nextDigestTime(channel: Pick<Channel, "id" | "digestHour">, after: Date, zone = localZone()): Date {
  const p = parts(after, zone);
  for (let day = 0; day < 3; day++) {
    const wall = Date.UTC(p.year, p.month - 1, p.day + day, channel.digestHour);
    const candidate = instant(wall, zone) + jitter(channel.id, wall);
    if (candidate > after.getTime()) return new Date(candidate);
  }
  throw new Error("Cannot schedule notification digest");
}
