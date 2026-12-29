import { Injectable, inject, signal } from '@angular/core';
import { ProposalPageSchema } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { SessionStore } from '../core/api/session.store';

@Injectable({ providedIn: 'root' })
export class ProposalCount {
  private readonly api = inject(ApiClient);
  private readonly session = inject(SessionStore);
  private latest = 0;
  readonly open = signal(0);

  async refresh(): Promise<void> {
    const request = ++this.latest;
    let open = 0;
    if (this.session.role() === 'admin') {
      try { open = (await this.api.get('/mcp/proposals?status=pending&page=1&perPage=1', ProposalPageSchema, { background: true })).total; } catch { }
    }
    if (request === this.latest) this.open.set(open);
  }
}
