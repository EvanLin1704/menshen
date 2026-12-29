import type { MetricsClock, MetricsTimer } from "../metrics/sampler";

export const NOW = Date.parse("2026-11-11T12:00:00Z");
export async function flush() { for (let i = 0; i < 80; i++) await Promise.resolve(); }
export class Clock implements MetricsClock {
  time = NOW;
  pending = new Map<MetricsTimer, { at: number; callback: () => void }>();
  now = () => this.time;
  setTimeout(callback: () => void, ms: number): MetricsTimer {
    const timer = { unref() {} }; this.pending.set(timer, { at: this.time + ms, callback }); return timer;
  }
  clearTimeout(timer: MetricsTimer) { this.pending.delete(timer); }
  async advance(ms: number) {
    const until = this.time + ms;
    for (;;) {
      const next = [...this.pending].sort((a, b) => a[1].at - b[1].at)[0];
      if (!next || next[1].at > until) break;
      this.time = next[1].at; this.pending.delete(next[0]); next[1].callback(); await flush();
    }
    this.time = until; await flush();
  }
}
