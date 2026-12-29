import { Injectable, computed, inject, signal } from '@angular/core';
import { SessionInfoSchema } from '@npc/shared';
import type { Role, SessionInfo } from '@npc/shared';
import type { ApiClient } from './api-client';
import { I18nService } from '../i18n/i18n';

export function hasRole(role: Role | null, minimum: Role): boolean {
  const ranks: readonly Role[] = ['viewer', 'operator', 'admin'];
  return role !== null && ranks.indexOf(role) >= ranks.indexOf(minimum);
}

@Injectable({ providedIn: 'root' })
export class SessionStore {
  private readonly i18n = inject(I18nService);
  private readonly session = signal<SessionInfo | null>(null);
  readonly user = computed(() => this.session()?.user ?? null);
  readonly role = computed(() => this.user()?.role ?? null);
  readonly csrfToken = computed(() => this.session()?.csrfToken ?? null);
  readonly totpEnabled = computed(() => this.session()?.totpEnabled ?? false);
  private loaded = false;
  private pending: Promise<void> | undefined;
  private revision = 0;

  set(session: SessionInfo): void { this.revision++; this.session.set(session); this.loaded = true; this.i18n.applyServerLanguage(session.language); }
  clear(): void { this.revision++; this.session.set(null); this.loaded = false; }

  async bootstrap(api: ApiClient): Promise<void> {
    if (this.loaded) return;
    if (this.pending) return this.pending;
    const revision = this.revision;
    this.pending = (async () => {
      try {
        const session = await api.get('/session', SessionInfoSchema, { authRedirect: false });
        if (revision === this.revision) this.set(session);
      } finally { this.pending = undefined; }
    })();
    return this.pending;
  }
}
