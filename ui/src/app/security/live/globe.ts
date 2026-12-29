/* eslint-disable security/detect-object-injection -- Indexes are numeric offsets into typed arrays built here; country codes come from the checked-in world asset. */
import { z } from '@npc/shared';

export const WorldDataSchema = z.object({
  step: z.number().int().positive().max(1000),
  countries: z.array(z.object({ c: z.string().regex(/^[A-Z]{2}$/), p: z.array(z.array(z.number().int()).max(20_000)).max(500) })).max(300),
  points: z.record(z.string().regex(/^[A-Z]{2}$/), z.tuple([z.number().int(), z.number().int()])),
});
export type WorldData = z.infer<typeof WorldDataSchema>;
type Vec3 = readonly [number, number, number];
interface Country {
  code: string;
  rings: Float32Array[];
  lonLat: Float32Array[];
  box: readonly [number, number, number, number];
}
export interface PreparedWorld { countries: Country[]; outlined: ReadonlySet<string>; anchors: ReadonlyMap<string, Vec3>; graticule: Float32Array[] }

const RAD = Math.PI / 180;
export function toVector(lon: number, lat: number): Vec3 {
  const phi = lat * RAD, lambda = lon * RAD;
  return [Math.cos(phi) * Math.cos(lambda), Math.cos(phi) * Math.sin(lambda), Math.sin(phi)];
}
export function prepareWorld(data: WorldData): PreparedWorld {
  const scale = 1 / data.step;
  const countries = data.countries.map(({ c, p }) => {
    let minLon = 180, minLat = 90, maxLon = -180, maxLat = -90;
    const lonLat = p.map(ring => Float32Array.from(ring, value => value * scale));
    const rings = lonLat.map(ring => {
      const out = new Float32Array(ring.length / 2 * 3);
      for (let i = 0, j = 0; i + 1 < ring.length; i += 2, j += 3) {
        const lon = ring[i]!, lat = ring[i + 1]!;
        minLon = Math.min(minLon, lon); maxLon = Math.max(maxLon, lon); minLat = Math.min(minLat, lat); maxLat = Math.max(maxLat, lat);
        out.set(toVector(lon, lat), j);
      }
      return out;
    });
    return { code: c, rings, lonLat, box: [minLon, minLat, maxLon, maxLat] as const };
  });
  const anchors = new Map(Object.entries(data.points).map(([code, [lon, lat]]) => [code, toVector(lon * scale, lat * scale)] as const));
  const graticule: Float32Array[] = [];
  const line = (points: Vec3[]) => { const out = new Float32Array(points.length * 3); points.forEach((point, i) => out.set(point, i * 3)); graticule.push(out); };
  for (let lon = -180; lon < 180; lon += 30) line(Array.from({ length: 61 }, (_, i) => toVector(lon, -90 + i * 3)));
  for (let lat = -60; lat <= 60; lat += 30) line(Array.from({ length: 121 }, (_, i) => toVector(-180 + i * 3, lat)));
  return { countries, outlined: new Set(countries.map(country => country.code)), anchors, graticule };
}

export class Rotation {
  private readonly sinL: number; private readonly cosL: number; private readonly sinP: number; private readonly cosP: number;
  constructor(readonly lon: number, readonly lat: number) {
    this.sinL = Math.sin(lon * RAD); this.cosL = Math.cos(lon * RAD); this.sinP = Math.sin(lat * RAD); this.cosP = Math.cos(lat * RAD);
  }
  apply(x: number, y: number, z: number): Vec3 {
    const a = x * this.cosL + y * this.sinL;
    return [-x * this.sinL + y * this.cosL, this.cosP * z - this.sinP * a, this.cosP * a + this.sinP * z];
  }
  invert(sx: number, sy: number): readonly [number, number] | null {
    const d = sx * sx + sy * sy;
    if (d > 1) return null;
    const sz = Math.sqrt(1 - d);
    const a = this.cosP * sz - this.sinP * sy, z = this.cosP * sy + this.sinP * sz;
    const x = a * this.cosL - sx * this.sinL, y = a * this.sinL + sx * this.cosL;
    return [Math.atan2(y, x) / RAD, Math.asin(Math.max(-1, Math.min(1, z))) / RAD];
  }
}

export type GlobeContext = Pick<CanvasRenderingContext2D, 'beginPath' | 'moveTo' | 'lineTo' | 'arc' | 'closePath' | 'fill' | 'stroke' | 'save' | 'restore' |
  'setTransform' | 'clearRect'> & { fillStyle: string | CanvasGradient | CanvasPattern; strokeStyle: string | CanvasGradient | CanvasPattern; lineWidth: number; globalAlpha: number; lineCap: CanvasLineCap };
export interface Disc { cx: number; cy: number; r: number }

const rimPoint = (a: Vec3, b: Vec3): readonly [number, number] => {
  const t = a[2] / (a[2] - b[2]);
  const x = a[0] + (b[0] - a[0]) * t, y = a[1] + (b[1] - a[1]) * t, length = Math.hypot(x, y) || 1;
  return [x / length, y / length];
};
export function traceRing(ctx: GlobeContext, ring: Float32Array, rotation: Rotation, disc: Disc): boolean {
  const n = ring.length / 3;
  const at = (i: number) => { const k = (i % n) * 3; return rotation.apply(ring[k]!, ring[k + 1]!, ring[k + 2]!); };
  let start = -1;
  for (let i = 0; i < n; i++) if (at(i)[2] >= 0) { start = i; break; }
  if (start < 0) return false;
  const { cx, cy, r } = disc;
  let previous = at(start), exit = 0;
  ctx.moveTo(cx + previous[0] * r, cy - previous[1] * r);
  for (let step = 1; step <= n; step++) {
    const current = at(start + step);
    if (previous[2] >= 0 && current[2] >= 0) ctx.lineTo(cx + current[0] * r, cy - current[1] * r);
    else if (previous[2] >= 0) { const [x, y] = rimPoint(previous, current); ctx.lineTo(cx + x * r, cy - y * r); exit = Math.atan2(y, x); }
    else if (current[2] >= 0) {
      const [x, y] = rimPoint(current, previous), entry = Math.atan2(y, x);
      let delta = entry - exit;
      while (delta > Math.PI) delta -= 2 * Math.PI;
      while (delta <= -Math.PI) delta += 2 * Math.PI;
      ctx.arc(cx, cy, r, -exit, -entry, delta > 0);
      ctx.lineTo(cx + current[0] * r, cy - current[1] * r);
    }
    previous = current;
  }
  ctx.closePath();
  return true;
}
function traceLine(ctx: GlobeContext, line: Float32Array, rotation: Rotation, disc: Disc): void {
  const { cx, cy, r } = disc;
  let previous: Vec3 | null = null;
  for (let k = 0; k < line.length; k += 3) {
    const current = rotation.apply(line[k]!, line[k + 1]!, line[k + 2]!);
    if (previous) {
      if (previous[2] >= 0 && current[2] >= 0) ctx.lineTo(cx + current[0] * r, cy - current[1] * r);
      else if (previous[2] >= 0) { const [x, y] = rimPoint(previous, current); ctx.lineTo(cx + x * r, cy - y * r); }
      else if (current[2] >= 0) { const [x, y] = rimPoint(current, previous); ctx.moveTo(cx + x * r, cy - y * r); ctx.lineTo(cx + current[0] * r, cy - current[1] * r); }
    } else if (current[2] >= 0) ctx.moveTo(cx + current[0] * r, cy - current[1] * r);
    previous = current;
  }
}

export interface GlobeColors { ocean: string; land: string; border: string; graticule: string; lit: string; stopped: string; target: string; halo: string }
interface Arc { from: Vec3; to: Vec3; omega: number; start: number }
interface Pulse { at: Vec3; start: number; size: number; color: 'lit' | 'stopped' }
const ARC_TRAVEL = 1400, ARC_FADE = 900, ARC_STATIC = 4000, PULSE_LIFE = 1400, TRAIL = 0.35, ARCS_MAX = 80, PULSES_MAX = 120;
const ease = (t: number) => 1 - (1 - t) ** 3;

export class Globe {
  lon = 121; lat = 18;
  target = 'TW';
  reducedMotion = false;
  intensity: ReadonlyMap<string, number> = new Map();
  private arcs: Arc[] = [];
  private pulses: Pulse[] = [];
  constructor(readonly world: PreparedWorld) {}

  disc(width: number, height: number): Disc {
    return { cx: width / 2, cy: height / 2, r: Math.max(10, Math.min(width, height) / 2 - 12) };
  }
  turn(dLon: number, dLat: number): void {
    this.lon = ((this.lon + dLon + 540) % 360) - 180;
    this.lat = Math.max(-35, Math.min(35, this.lat + dLat));
  }
  hit(x: number, y: number, width: number, height: number): string | null {
    const disc = this.disc(width, height), rotation = new Rotation(this.lon, this.lat);
    const lonLat = rotation.invert((x - disc.cx) / disc.r, (disc.cy - y) / disc.r);
    if (!lonLat) return null;
    const [lon, lat] = lonLat;
    for (const country of this.world.countries) {
      const [minLon, minLat, maxLon, maxLat] = country.box;
      if (lon < minLon || lon > maxLon || lat < minLat || lat > maxLat) continue;
      let inside = false;
      for (const ring of country.lonLat) {
        for (let i = 0, j = ring.length - 2; i < ring.length; j = i, i += 2) {
          const xi = ring[i]!, yi = ring[i + 1]!, xj = ring[j]!, yj = ring[j + 1]!;
          if ((yi > lat) !== (yj > lat) && lon < (xj - xi) * (lat - yi) / (yj - yi) + xi) inside = !inside;
        }
      }
      if (inside) return country.code;
    }
    for (const [code, anchor] of this.world.anchors) {
      if (this.world.outlined.has(code)) continue;
      const [px, py, pz] = rotation.apply(...anchor);
      if (pz > 0 && Math.hypot(disc.cx + px * disc.r - x, disc.cy - py * disc.r - y) <= 7) return code;
    }
    return null;
  }
  addStopped(country: string, now: number): boolean {
    const from = this.world.anchors.get(country), to = this.world.anchors.get(this.target);
    if (!from) return false;
    if (!to || country === this.target) { this.addPulse(country, 1, now, 'stopped'); return true; }
    const omega = Math.acos(Math.max(-1, Math.min(1, from[0] * to[0] + from[1] * to[1] + from[2] * to[2])));
    this.arcs.push({ from, to, omega, start: now });
    if (this.arcs.length > ARCS_MAX) this.arcs.splice(0, this.arcs.length - ARCS_MAX);
    return true;
  }
  addPulse(country: string, size: number, now: number, color: Pulse['color'] = 'lit'): void {
    const at = this.world.anchors.get(country);
    if (!at || this.reducedMotion) return;
    this.pulses.push({ at, start: now, size: Math.max(0.2, Math.min(1, size)), color });
    if (this.pulses.length > PULSES_MAX) this.pulses.splice(0, this.pulses.length - PULSES_MAX);
  }
  get busy(): boolean { return this.arcs.length > 0 || this.pulses.length > 0; }

  draw(ctx: GlobeContext, width: number, height: number, now: number, colors: GlobeColors): void {
    const disc = this.disc(width, height), { cx, cy, r } = disc, rotation = new Rotation(this.lon, this.lat);
    ctx.clearRect(0, 0, width, height);
    ctx.globalAlpha = 1; ctx.lineCap = 'round';
    ctx.beginPath(); ctx.arc(cx, cy, r + 6, 0, 2 * Math.PI); ctx.fillStyle = colors.halo; ctx.fill();
    ctx.beginPath(); ctx.arc(cx, cy, r, 0, 2 * Math.PI); ctx.fillStyle = colors.ocean; ctx.fill();
    ctx.beginPath(); for (const line of this.world.graticule) traceLine(ctx, line, rotation, disc);
    ctx.strokeStyle = colors.graticule; ctx.lineWidth = 0.6; ctx.stroke();
    const borders: Country[] = [];
    ctx.beginPath();
    for (const country of this.world.countries) {
      let drawn = false;
      for (const ring of country.rings) drawn = traceRing(ctx, ring, rotation, disc) || drawn;
      if (drawn) borders.push(country);
    }
    ctx.fillStyle = colors.land; ctx.fill('evenodd');
    for (const country of borders) {
      const strength = this.intensity.get(country.code) ?? 0;
      if (strength <= 0) continue;
      ctx.beginPath(); for (const ring of country.rings) traceRing(ctx, ring, rotation, disc);
      ctx.globalAlpha = 0.18 + 0.67 * strength; ctx.fillStyle = colors.lit; ctx.fill('evenodd');
    }
    ctx.globalAlpha = 1;
    ctx.beginPath(); for (const country of borders) for (const ring of country.rings) traceRing(ctx, ring, rotation, disc);
    ctx.strokeStyle = colors.border; ctx.lineWidth = 0.7; ctx.stroke();
    for (const [code, strength] of this.intensity) {
      if (strength <= 0 || this.world.outlined.has(code)) continue;
      const anchor = this.world.anchors.get(code); if (!anchor) continue;
      const [x, y, z] = rotation.apply(...anchor); if (z <= 0) continue;
      ctx.beginPath(); ctx.arc(cx + x * r, cy - y * r, 2.5 + 2 * strength, 0, 2 * Math.PI);
      ctx.globalAlpha = 0.45 + 0.5 * strength; ctx.fillStyle = colors.lit; ctx.fill();
    }
    ctx.globalAlpha = 1;
    this.drawPulses(ctx, rotation, disc, now, colors);
    this.drawArcs(ctx, rotation, disc, now, colors);
    const target = this.world.anchors.get(this.target);
    if (target) {
      const [x, y, z] = rotation.apply(...target);
      if (z > 0) {
        ctx.beginPath(); ctx.arc(cx + x * r, cy - y * r, 4.5, 0, 2 * Math.PI); ctx.fillStyle = colors.target; ctx.fill();
        ctx.beginPath(); ctx.arc(cx + x * r, cy - y * r, 8, 0, 2 * Math.PI); ctx.strokeStyle = colors.target; ctx.lineWidth = 1.5; ctx.stroke();
      }
    }
  }
  private drawPulses(ctx: GlobeContext, rotation: Rotation, { cx, cy, r }: Disc, now: number, colors: GlobeColors): void {
    this.pulses = this.pulses.filter(pulse => now - pulse.start < PULSE_LIFE);
    for (const pulse of this.pulses) {
      const [x, y, z] = rotation.apply(...pulse.at); if (z <= 0) continue;
      const t = (now - pulse.start) / PULSE_LIFE;
      ctx.beginPath(); ctx.arc(cx + x * r, cy - y * r, 3 + ease(t) * (8 + 14 * pulse.size), 0, 2 * Math.PI);
      ctx.globalAlpha = (1 - t) * 0.9; ctx.strokeStyle = pulse.color === 'stopped' ? colors.stopped : colors.lit; ctx.lineWidth = 1.5; ctx.stroke();
    }
    ctx.globalAlpha = 1;
  }
  private arcPoint(arc: Arc, t: number, rotation: Rotation): readonly [number, number, boolean] {
    const s = Math.sin(arc.omega) || 1, a = Math.sin((1 - t) * arc.omega) / s, b = Math.sin(t * arc.omega) / s;
    const lift = 1 + (0.04 + 0.3 * arc.omega / Math.PI) * Math.sin(Math.PI * t);
    const [x, y, z] = rotation.apply((arc.from[0] * a + arc.to[0] * b) * lift, (arc.from[1] * a + arc.to[1] * b) * lift, (arc.from[2] * a + arc.to[2] * b) * lift);
    return [x, y, z > 0 || x * x + y * y > 1];
  }
  private drawArcs(ctx: GlobeContext, rotation: Rotation, disc: Disc, now: number, colors: GlobeColors): void {
    const life = this.reducedMotion ? ARC_STATIC : ARC_TRAVEL + ARC_FADE;
    this.arcs = this.arcs.filter(arc => now - arc.start < life);
    const { cx, cy, r } = disc, steps = 40;
    ctx.strokeStyle = colors.stopped; ctx.fillStyle = colors.stopped;
    for (const arc of this.arcs) {
      const age = now - arc.start;
      let head: number, tail: number, fade: number;
      if (this.reducedMotion) { head = 1; tail = 0; fade = 1 - Math.max(0, age - ARC_STATIC + 1000) / 1000; }
      else if (age < ARC_TRAVEL) { head = ease(age / ARC_TRAVEL); tail = Math.max(0, head - TRAIL); fade = 1; }
      else { const t = (age - ARC_TRAVEL) / ARC_FADE; head = 1; tail = Math.min(1, 1 - TRAIL + TRAIL * t); fade = 1 - t; }
      let previous: readonly [number, number, boolean] | null = null;
      for (let i = 0; i <= steps; i++) {
        const t = tail + (head - tail) * i / steps, point = this.arcPoint(arc, t, rotation);
        if (previous && previous[2] && point[2]) {
          ctx.beginPath(); ctx.moveTo(cx + previous[0] * r, cy - previous[1] * r); ctx.lineTo(cx + point[0] * r, cy - point[1] * r);
          ctx.globalAlpha = fade * (this.reducedMotion ? 0.8 : 0.15 + 0.85 * i / steps); ctx.lineWidth = 1.2 + 1.3 * i / steps; ctx.stroke();
        }
        previous = point;
      }
      const tip = this.arcPoint(arc, head, rotation);
      if (!this.reducedMotion && tip[2] && age < ARC_TRAVEL) {
        ctx.beginPath(); ctx.arc(cx + tip[0] * r, cy - tip[1] * r, 2.6, 0, 2 * Math.PI); ctx.globalAlpha = 1; ctx.fill();
      }
      if (!this.reducedMotion && age >= ARC_TRAVEL && tip[2]) {
        const t = (age - ARC_TRAVEL) / ARC_FADE;
        ctx.beginPath(); ctx.arc(cx + tip[0] * r, cy - tip[1] * r, 4 + ease(t) * 12, 0, 2 * Math.PI);
        ctx.globalAlpha = 1 - t; ctx.lineWidth = 1.5; ctx.stroke();
      }
    }
    ctx.globalAlpha = 1;
  }
}
