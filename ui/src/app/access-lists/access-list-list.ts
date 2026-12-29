import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, effect, inject, untracked } from '@angular/core';
import { RouterLink, RouterOutlet } from '@angular/router';
import { AccessListSchema, DeleteMutationResponseSchema } from '@npc/shared';
import type { AccessList, ApplyResult } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { fetchAll, LocalTable, ResourcePermissions, ResourceState } from '../hosts/resource-state';
import { ApplyResultComponent } from '../ui/apply-result/apply-result';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { DataTableComponent } from '../ui/data-table/data-table';
import { IconComponent } from '../ui/icon/icon';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { PaginationComponent } from '../ui/pagination/pagination';
import { AccessListChanges } from './access-list-changes';

@Component({
  selector: 'app-access-list-list', standalone: true,
  imports: [TranslatePipe, RouterLink, RouterOutlet, ApplyResultComponent, BadgeComponent, ButtonComponent, DataTableComponent, IconComponent, PageHeaderComponent, PaginationComponent],
  templateUrl: './access-list-list.html',
  styles: `.chip > app-icon { width: 12px; height: 12px; color: var(--color-faint); } .chip.more { border-style: dashed; background: none; color: var(--color-muted); }
    td.name { min-width: 200px; overflow-wrap: break-word; }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AccessListListComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient);
  private readonly confirm = inject(ConfirmService); private readonly changes = inject(AccessListChanges);
  readonly title: TranslationKey = 'Access lists';
  readonly description: TranslationKey = 'Protect proxy hosts with basic-auth users and client address rules.';
  readonly permissions = new ResourcePermissions(); readonly loading = new ActionState(); readonly state = new ResourceState();
  readonly table = new LocalTable<AccessList>(list => [list.name, ...list.auth.map(user => user.username), ...list.clients.map(client => client.address)].join(' '));
  readonly failedApply = computed((): ApplyResult | null => { const apply = this.state.apply(); return apply && (apply.status === 'failed' || apply.status === 'rolled_back') ? apply : null; });
  private readonly createdAt = Date.now();
  constructor() {
    void this.load();
    effect(() => {
      const change = this.changes.last();
      if (!change || change.at < this.createdAt) return;
      untracked(() => {
        const items = this.table.items(), exists = items.some(item => item.id === change.list.id);
        this.table.replace(exists ? items.map(item => item.id === change.list.id ? change.list : item) : [change.list, ...items]);
      });
    });
  }
  load(): Promise<void> { return this.loading.run(async () => this.table.replace(await fetchAll(this.api, '/access-lists', AccessListSchema))); }
  usernames(users: AccessList['auth']): string { return users.map(user => user.username).join(', '); }
  count(list: AccessList, directive: 'allow' | 'deny'): number { return list.clients.filter(client => client.directive === directive).length; }
  firstRule(list: AccessList): string {
    const [first] = list.clients;
    return first ? `${this.i18n.t(first.directive === 'deny' ? 'Deny' : 'Allow')} ${first.address}${list.clients.length > 1 ? ' …' : ''}` : '';
  }
  async remove(list: AccessList): Promise<void> {
    if (!await this.confirm.ask({ title: 'Delete access list', message: message('Delete access list {name}? Hosts using this list must be updated first.', { name: list.name }), confirmLabel: 'Delete access list' })) return;
    await this.state.run(async () => { const result = await this.api.delete(`/access-lists/${list.id}`, DeleteMutationResponseSchema); this.state.report(result.apply); this.table.replace(this.table.items().filter(item => item.id !== list.id)); });
  }
}
