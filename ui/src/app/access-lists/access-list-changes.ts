import { Injectable, signal } from '@angular/core';
import type { AccessList } from '@npc/shared';

@Injectable({ providedIn: 'root' })
export class AccessListChanges {
  readonly last = signal<{ readonly list: AccessList; readonly at: number } | null>(null);
  saved(list: AccessList): void { this.last.set({ list, at: Date.now() }); }
}
