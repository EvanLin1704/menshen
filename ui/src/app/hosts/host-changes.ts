import { Injectable, signal } from '@angular/core';
import type { Host, HostKind } from './host-model';

@Injectable({ providedIn: 'root' })
export class HostChanges {
  readonly last = signal<{ readonly kind: HostKind; readonly host: Host; readonly at: number } | null>(null);
  saved(kind: HostKind, host: Host): void { this.last.set({ kind, host, at: Date.now() }); }
}
