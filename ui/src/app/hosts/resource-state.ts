import { message } from '../core/i18n/i18n';
import { computed, inject, signal } from '@angular/core';
import type { AbstractControl } from '@angular/forms';
import { pageSchema, z } from '@npc/shared';
import type { ApplyResult } from '@npc/shared';
import { ApiClient, ApiClientError } from '../core/api/api-client';
import { SessionStore } from '../core/api/session.store';
import { ActionState } from '../core/forms/action-state';
import { ToastService } from '../ui/toast/toast.service';

export async function fetchAll<T>(api: ApiClient, path: string, schema: z.ZodType<T>): Promise<T[]> {
  const items: T[] = [];
  for (let page = 1; ; page++) {
    const result = await api.get(`${path}?page=${page}&perPage=200`, pageSchema(schema));
    items.push(...result.items);
    if (items.length >= result.total || result.items.length === 0) return items;
  }
}

export class ResourceState extends ActionState {
  readonly apply = signal<ApplyResult | null>(null);
  private readonly toasts = inject(ToastService);
  report(apply: ApplyResult): void {
    this.apply.set(apply);
    const failed = apply.status === 'failed' || apply.status === 'rolled_back';
    this.toasts.show(message('nginx: {status}. {error}', { status: message(apply.status), error: { key: apply.error ?? '', params: {} } }), failed ? 'error' : 'success');
  }
  override run(action: () => Promise<void>, form?: AbstractControl): Promise<void> {
    return super.run(async () => {
      try { await action(); }
      catch (error) {
        if (error instanceof ApiClientError && error.code === 'nginx_rejected') {
          const details = error.details;
          const output = typeof details === 'string' ? details :
            details && typeof details === 'object' && !Array.isArray(details) && typeof details['nginxTestOutput'] === 'string' ? details['nginxTestOutput'] : undefined;
          this.report({ generationId: null, status: 'failed', error: error.message, ...(output === undefined ? {} : { nginxTestOutput: output }) });
        }
        throw error;
      }
    }, form);
  }
}

export class ResourcePermissions {
  readonly session = inject(SessionStore);
  readonly admin = computed(() => this.session.role() === 'admin');
  readonly writable = computed(() => this.session.role() === 'admin' || this.session.role() === 'operator');
  canEdit(item: { ownerUserId: number }): boolean {
    return this.admin() || (this.writable() && item.ownerUserId === this.session.user()?.id);
  }
}

export class LocalTable<T> {
  readonly items = signal<T[]>([]);
  readonly query = signal('');
  readonly page = signal(1);
  readonly filtered = computed(() => this.items().filter(item => this.text(item).toLowerCase().includes(this.query().toLowerCase())));
  readonly rows = computed(() => this.filtered().slice((this.page() - 1) * this.perPage, this.page() * this.perPage));
  constructor(private readonly text: (item: T) => string, readonly perPage = 50) {}
  filter(value: string): void { this.query.set(value); this.page.set(1); }
  replace(items: T[]): void { this.items.set(items); this.page.set(Math.max(1, Math.min(this.page(), Math.ceil(this.filtered().length / this.perPage)))); }
}
