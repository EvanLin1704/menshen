import { DestroyRef, Injectable, inject, signal } from '@angular/core';
import { HealthzSchema } from '@npc/shared';
import type { Healthz } from '@npc/shared';

type HealthState = { status: 'loading' } | { status: 'ok'; health: Healthz } | { status: 'unavailable' };

@Injectable({ providedIn: 'root' })
export class HealthService {
  private readonly current = signal<HealthState>({ status: 'loading' });
  readonly state = this.current.asReadonly();
  private controller: AbortController | undefined;

  constructor() { inject(DestroyRef).onDestroy(() => this.controller?.abort()); }

  async refresh(): Promise<void> {
    this.controller?.abort();
    const controller = new AbortController();
    this.controller = controller;
    this.current.set({ status: 'loading' });
    try {
      const response = await fetch('/healthz', { headers: { Accept: 'application/json' }, credentials: 'same-origin', cache: 'no-store', redirect: 'error', signal: AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]) });
      if (!response.ok) throw new Error('Health endpoint unavailable');
      const body: unknown = await response.json();
      const result = HealthzSchema.safeParse(body, { jitless: true });
      if (!result.success) throw new Error('Invalid health response');
      if (this.controller === controller && !controller.signal.aborted) this.current.set({ status: 'ok', health: result.data });
    } catch {
      if (this.controller === controller && !controller.signal.aborted) this.current.set({ status: 'unavailable' });
    }
  }
}
