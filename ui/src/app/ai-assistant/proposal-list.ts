import { ChangeDetectionStrategy, Component, inject, input, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ProposalPageSchema } from '@npc/shared';
import type { ProposalStatus, ProposalSummary } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import type { RequestOptions } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { I18nService, LocaleDatePipe, TranslatePipe } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { LocalTable } from '../hosts/resource-state';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { DataTableComponent } from '../ui/data-table/data-table';
import { IconComponent } from '../ui/icon/icon';
import { PaginationComponent } from '../ui/pagination/pagination';
import { isOpen, riskList, riskText, sortedRisks, statusTexts } from './proposal-text';
import type { Tone } from './proposal-text';

const limit = 200;

@Component({
  selector: 'app-proposal-list', standalone: true,
  imports: [RouterLink, LocaleDatePipe, TranslatePipe, BadgeComponent, ButtonComponent, DataTableComponent, IconComponent, PaginationComponent],
  templateUrl: './proposal-list.html', styleUrl: './proposal-list.css', changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '(window:focus)': 'refresh()' },
})
export class ProposalListComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient);
  readonly enabled = input.required<boolean>();
  readonly loading = new ActionState(); readonly truncated = signal(false);
  readonly table = new LocalTable<ProposalSummary>(item => String(item.id), 10);
  readonly statusTexts = statusTexts; readonly limit = limit;

  constructor() { void this.load(); }
  load(): Promise<void> { return this.loading.run(() => this.read()); }
  async refresh(): Promise<void> {
    if (this.loading.busy()) return;
    try { await this.read({ background: true }); } catch { }
  }
  private async read(options?: RequestOptions): Promise<void> {
    const page = (query: string) => this.api.get(`/mcp/proposals?${query}page=1&perPage=${limit}`, ProposalPageSchema, options);
    const recent = await page(''), truncated = recent.total > recent.items.length;
    const older = truncated ? await Promise.all((['pending', 'applying'] as const satisfies readonly ProposalStatus[]).map(status => page(`status=${status}&`))) : [];
    const items = [...new Map([...recent.items, ...older.flatMap(result => result.items)].map(item => [item.id, item])).values()].sort((a, b) => b.id - a.id);
    this.truncated.set(truncated);
    this.table.replace([...items.filter(item => isOpen(item.status)), ...items.filter(item => !isOpen(item.status))]);
  }

  marker(item: ProposalSummary): { readonly label: TranslationKey; readonly tone: Tone; readonly more: number; readonly all: string } | null {
    const [first, ...rest] = sortedRisks(item.risks);
    return first ? { ...riskText(first), more: rest.length, all: riskList(item.risks, this.i18n) } : null;
  }
  ended(item: ProposalSummary): string { return item.finishedAt ?? item.decidedAt ?? (item.status === 'expired' ? item.expiresAt : item.createdAt); }
}
