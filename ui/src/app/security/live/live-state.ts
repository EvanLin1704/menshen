import { LIVE_EVENTS_MAX } from '@npc/shared';
import type { LiveCountry, LiveEvent, LiveSnapshot, LiveTick } from '@npc/shared';

export interface CountryTotals { readonly requests: number; readonly stopped: number }
export interface LiveState {
  readonly at: number;
  readonly geoip: boolean;
  readonly available: boolean;
  readonly totals: ReadonlyMap<string, CountryTotals>;
  readonly events: readonly LiveEvent[];
  readonly samples: readonly { at: number; requests: number }[];
  readonly dropped: number;
}
const RATE_WINDOW_MS = 10_000;

export const emptyLiveState: LiveState = { at: 0, geoip: true, available: true, totals: new Map(), events: [], samples: [], dropped: 0 };

export function fromSnapshot(snapshot: LiveSnapshot): LiveState {
  return {
    at: Date.parse(snapshot.at), geoip: snapshot.geoip, available: snapshot.available,
    totals: new Map(snapshot.countries.map(country => [country.country, { requests: country.requests, stopped: country.stopped }])),
    events: [...snapshot.events].reverse().slice(0, LIVE_EVENTS_MAX), samples: [], dropped: 0,
  };
}

export function applyTick(state: LiveState, tick: LiveTick): LiveState {
  const at = Date.parse(tick.at), totals = new Map(state.totals);
  let requests = 0;
  for (const delta of tick.countries) {
    const before = totals.get(delta.country) ?? { requests: 0, stopped: 0 };
    totals.set(delta.country, { requests: before.requests + delta.requests, stopped: before.stopped + delta.stopped });
    requests += delta.requests;
  }
  return {
    at, geoip: state.geoip, available: tick.available, totals,
    events: [...[...tick.events].reverse(), ...state.events].slice(0, LIVE_EVENTS_MAX),
    samples: [...state.samples, { at, requests }].filter(sample => at - sample.at < RATE_WINDOW_MS),
    dropped: state.dropped + tick.dropped,
  };
}

export function requestRate(state: LiveState): number | null {
  const [first, ...rest] = state.samples;
  if (!first || !rest.length) return null;
  const seconds = (rest[rest.length - 1]!.at - first.at) / 1000;
  return seconds > 0 ? rest.reduce((sum, sample) => sum + sample.requests, 0) / seconds : null;
}

export interface CountryRow extends CountryTotals { readonly country: string }
export function topCountries(totals: ReadonlyMap<string, CountryTotals>, limit = 10): CountryRow[] {
  return [...totals].map(([country, value]) => ({ country, ...value }))
    .filter(row => row.requests > 0 || row.stopped > 0)
    .sort((a, b) => b.requests - a.requests || b.stopped - a.stopped || a.country.localeCompare(b.country)).slice(0, limit);
}
export function sumTotals(totals: ReadonlyMap<string, CountryTotals>): { requests: number; stopped: number; countries: number } {
  let requests = 0, stopped = 0, countries = 0;
  for (const [country, value] of totals) {
    requests += value.requests; stopped += value.stopped;
    if (country !== 'ZZ' && value.requests > 0) countries++;
  }
  return { requests, stopped, countries };
}
export function intensities(totals: ReadonlyMap<string, CountryTotals>): Map<string, number> {
  let max = 0;
  for (const [country, value] of totals) if (country !== 'ZZ') max = Math.max(max, value.requests);
  const out = new Map<string, number>();
  if (max <= 0) return out;
  for (const [country, value] of totals) if (country !== 'ZZ' && value.requests > 0) out.set(country, Math.log1p(value.requests) / Math.log1p(max));
  return out;
}
export const pulseSize = (delta: LiveCountry): number => Math.min(1, Math.log10(1 + delta.requests) / 3);
