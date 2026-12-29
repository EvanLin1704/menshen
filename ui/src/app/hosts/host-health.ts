import { DOCUMENT } from '@angular/common';
import { DestroyRef, inject, signal } from '@angular/core';
import { HealthStatusesSchema } from '@npc/shared';
import type { HealthKind, HealthState, HealthStatus } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import type { TranslationKey } from '../core/i18n/i18n';
import type { Host, HostKind } from './host-model';

const refreshEvery = 30_000;

interface HealthLook { readonly label: TranslationKey; readonly tone: 'success' | 'danger' | 'neutral' }
export interface HealthView extends HealthLook, Pick<HealthStatus, 'state' | 'since' | 'error' | 'httpStatus'> {}
function look(state: HealthState): HealthLook {
  switch (state) {
    case 'up': return { label: 'Healthy', tone: 'success' };
    case 'down': return { label: 'Down', tone: 'danger' };
    case 'pending': return { label: 'Checking', tone: 'neutral' };
  }
}

export class HostHealth {
  private readonly api = inject(ApiClient);
  private readonly document = inject(DOCUMENT);
  private readonly kind: HealthKind | null;
  private readonly statuses = signal<ReadonlyMap<number, HealthStatus>>(new Map());
  private latest = 0; private timer: ReturnType<typeof setTimeout> | undefined; private destroyed = false;

  constructor(kind: HostKind) {
    this.kind = kind === 'proxy' ? 'proxy' : kind === 'streams' ? 'stream' : null;
    if (this.kind === null) return;
    const visibilityChanged = () => { if (this.visible()) void this.refresh(); else clearTimeout(this.timer); };
    this.document.addEventListener('visibilitychange', visibilityChanged);
    inject(DestroyRef).onDestroy(() => {
      this.destroyed = true; this.latest++; clearTimeout(this.timer);
      this.document.removeEventListener('visibilitychange', visibilityChanged);
    });
  }

  view(host: Host): HealthView | null {
    if (!host.enabled || !('healthCheck' in host) || !host.healthCheck) return null;
    const { state, since, error, httpStatus } = this.statuses().get(host.id) ?? { state: 'pending', since: null, error: null, httpStatus: null };
    return { ...look(state), state, since, error, httpStatus };
  }
  async refresh(): Promise<void> {
    if (this.kind === null || this.destroyed) return;
    const request = ++this.latest;
    clearTimeout(this.timer);
    try {
      const { items } = await this.api.get('/health-checks', HealthStatusesSchema, { background: true });
      if (request === this.latest) this.statuses.set(new Map(items.filter(item => item.kind === this.kind).map(item => [item.id, item])));
    } catch { }
    if (request === this.latest && this.visible()) this.timer = setTimeout(() => void this.refresh(), refreshEvery);
  }
  private visible(): boolean { return this.document.visibilityState === 'visible'; }
}
