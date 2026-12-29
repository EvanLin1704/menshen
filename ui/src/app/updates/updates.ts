import { MessageCatalog } from '../core/i18n/catalog';
import { I18nService, TranslatePipe, LocaleDatePipe, message } from '../core/i18n/i18n';
import type { TranslationKey } from '../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { ActivatedRoute } from '@angular/router';
import { AdvisoryPageSchema, AdvisorySchema, AdvisoryStatusSchema, AdvisoryUpdateSchema, CheckResultSchema, IntelSourcesSchema, InventorySchema, ReleasePageSchema, SeveritySchema, z } from '@npc/shared';
import type { Advisory, CheckResult, IntelSources, Inventory, InventoryItem, Release, Severity } from '@npc/shared';
import { ApiClient, ApiClientError } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { zodValidator } from '../core/forms/zod-validator';
import { FormErrorsComponent, watchForm } from '../hosts/form-errors';
import { ResourcePermissions } from '../hosts/resource-state';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { DataTableComponent } from '../ui/data-table/data-table';
import { DialogComponent } from '../ui/dialog/dialog';
import { IconComponent } from '../ui/icon/icon';
import { PaginationComponent } from '../ui/pagination/pagination';
import { ToastService } from '../ui/toast/toast.service';
import { bySeverity, localDate, openAdvisories, severityTone, ShortDatePipe, statusClass, utcDate } from './presentation';
import { SectionHeaderComponent } from './section-header';
import { updatesPages } from './updates.routes';

type InventoryView = 'all' | 'updates' | 'advisories';
const descriptions: Record<string, TranslationKey> = {
  inventory: 'Versions shipped in this image compared with the latest upstream releases.',
  releases: 'Upstream releases the update checks have seen.',
  advisories: 'Security advisories that match the shipped components.',
  sources: 'Where the update checks get their data, and when each source runs next.',
};

@Component({
  selector: 'app-updates', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, ShortDatePipe, ReactiveFormsModule, BadgeComponent, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, PaginationComponent, FormErrorsComponent, SectionHeaderComponent],
  templateUrl: './updates.html', styleUrl: './updates.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class UpdatesComponent {
  readonly i18n = inject(I18nService);
  readonly catalog = inject(MessageCatalog);
  private readonly api = inject(ApiClient);
  private readonly toasts = inject(ToastService);
  readonly page = inject(ActivatedRoute).snapshot.data['page'] as string;
  readonly title = message('Updates'); readonly pagesLabel = message('Updates pages');
  readonly pages = updatesPages; readonly description = message(descriptions[this.page] ?? descriptions['inventory']!);
  readonly permissions = new ResourcePermissions(); readonly loading = new ActionState(); readonly mutation = new ActionState();
  readonly inventory = signal<Inventory | null>(null); readonly sources = signal<IntelSources | null>(null);
  readonly releases = signal<Release[]>([]); readonly advisories = signal<Advisory[]>([]); readonly checkResult = signal<CheckResult | null>(null);
  readonly notice = signal('');
  readonly filter = signal(''); readonly kind = signal(''); readonly view = signal<InventoryView>('all'); readonly inventoryPage = signal(1);
  readonly rows = computed(() => {
    const query = this.filter().toLowerCase(), kind = this.kind(), view = this.view();
    return this.inventory()?.items.filter(item => (!kind || item.kind === kind) && (view === 'all' || (view === 'updates' ? item.newer : openAdvisories(item) > 0)) &&
      `${item.label} ${item.component} ${item.kind} ${item.version} ${item.latestVersion ?? ''} ${item.sourceStatus}`.toLowerCase().includes(query)) ?? [];
  });
  readonly pageRows = computed(() => this.rows().slice((this.inventoryPage() - 1) * this.perPage, this.inventoryPage() * this.perPage));
  readonly kinds = computed(() => [...new Set(this.inventory()?.items.map(item => item.kind) ?? [])]);
  readonly summary = computed(() => {
    const items = this.inventory()?.items ?? [], totals = new Map<Severity, number>(), kinds = new Map<string, number>();
    for (const item of items) {
      for (const severity of this.severities) totals.set(severity, (totals.get(severity) ?? 0) + bySeverity(item.advisories, severity));
      kinds.set(item.kind, (kinds.get(item.kind) ?? 0) + 1);
    }
    return { components: items.length, updates: items.filter(item => item.newer).length, totals, kinds: [...kinds] };
  });
  readonly sourceSummary = computed(() => {
    const items = this.sources()?.items ?? [], times = (values: (string | null)[]) => values.filter((value): value is string => !!value).sort();
    return { total: items.length, failing: items.filter(item => item.lastStatus === 'failed').length, last: times(items.map(item => item.lastCheckedAt)).at(-1) ?? null, next: times(items.map(item => item.nextCheckAt))[0] ?? null };
  });
  readonly newerOnly = signal(true); readonly severity = signal(''); readonly status = signal('open');
  readonly currentPage = signal(1); readonly total = signal(0); readonly perPage = 50;
  readonly severities = SeveritySchema.options; readonly statuses = AdvisoryStatusSchema.options; readonly tone = severityTone; readonly statusClass = statusClass;
  readonly selected = signal<Advisory | null>(null); readonly dialog = viewChild.required<DialogComponent>('ignoreDialog');
  readonly detail = signal<Advisory | null>(null); readonly detailDialog = viewChild.required<DialogComponent>('detailDialog');
  readonly ignoreForm = new FormGroup({ until: new FormControl('', { nonNullable: true }), note: new FormControl('', { nonNullable: true }) });
  private readonly ignoreSchema = z.unknown().transform((value): unknown => {
    const fields = value as { until: string; note: string };
    return { status: 'ignored', ignoredUntil: utcDate(fields.until), note: fields.note };
  }).pipe(AdvisoryUpdateSchema);
  constructor() { watchForm(this.ignoreForm); this.ignoreForm.setValidators(zodValidator(this.ignoreSchema)); void this.load(); }
  load(): Promise<void> { return this.loading.run(async () => {
    const query = new URLSearchParams({ page: String(this.currentPage()), perPage: String(this.perPage) });
    switch (this.page) {
      case 'inventory': this.inventory.set(await this.api.get('/updates/inventory', InventorySchema)); this.clampInventoryPage(); break;
      case 'releases': {
        if (this.newerOnly()) query.set('newerOnly', 'true');
        const result = await this.api.get(`/updates/releases?${query}`, ReleasePageSchema);
        this.releases.set(result.items); this.total.set(result.total); break;
      }
      case 'advisories': {
        if (this.severity()) query.set('severity', this.severity()); if (this.status()) query.set('status', this.status());
        const result = await this.api.get(`/updates/advisories?${query}`, AdvisoryPageSchema);
        this.advisories.set(result.items); this.total.set(result.total); break;
      }
      case 'sources': this.sources.set(await this.api.get('/updates/sources', IntelSourcesSchema)); break;
    }
  }); }
  search(value: string): void { this.filter.set(value); this.inventoryPage.set(1); }
  filterInventory(kind: string, view: string): void { this.kind.set(kind); this.view.set(view === 'updates' || view === 'advisories' ? view : 'all'); this.inventoryPage.set(1); }
  private clampInventoryPage(): void { this.inventoryPage.set(Math.max(1, Math.min(this.inventoryPage(), Math.ceil(this.rows().length / this.perPage)))); }
  openCount(item: InventoryItem): number { return openAdvisories(item); }
  statusTone(status: Advisory['status']): 'info' | 'success' | 'neutral' { return status === 'open' ? 'info' : status === 'fixed_in_image' ? 'success' : 'neutral'; }
  paginate(page: number): void { if (!this.loading.busy()) { this.currentPage.set(page); void this.load(); } }
  filterReleases(value: boolean): void { if (!this.loading.busy()) { this.newerOnly.set(value); this.currentPage.set(1); void this.load(); } }
  filterAdvisories(severity: string, status: string): void { if (!this.loading.busy()) { this.severity.set(severity); this.status.set(status); this.currentPage.set(1); void this.load(); } }
  showDetails(item: Advisory): void { this.detail.set(item); this.detailDialog().show(); }
  openIgnore(item: Advisory): void {
    if (!this.permissions.admin() || this.mutation.busy()) return;
    this.detailDialog().close();
    this.selected.set(item); this.mutation.error.set(''); this.ignoreForm.reset({ until: localDate(item.ignoredUntil), note: item.note }); this.dialog().show();
  }
  ignore(): Promise<void> {
    const item = this.selected(); if (!item || !this.permissions.admin()) return Promise.resolve();
    return this.mutation.run(async () => {
      const updated = await this.api.patch(`/updates/advisories/${encodeURIComponent(item.id)}`, AdvisorySchema, this.ignoreSchema.parse(this.ignoreForm.getRawValue(), { jitless: true }));
      this.replace(updated); this.dialog().close(); this.toasts.show(message('{id} is ignored.', { id: updated.id }), 'success'); await this.load();
    }, this.ignoreForm);
  }
  unignore(item: Advisory): Promise<void> {
    if (!this.permissions.admin()) return Promise.resolve();
    return this.mutation.run(async () => {
      const updated = await this.api.patch(`/updates/advisories/${encodeURIComponent(item.id)}`, AdvisorySchema, { status: 'open', ignoredUntil: null });
      this.replace(updated); this.toasts.show(message('{id} is open again.', { id: updated.id }), 'success'); await this.load();
    });
  }
  private replace(updated: Advisory): void {
    this.advisories.update(items => items.map(row => row.id === updated.id ? updated : row));
    if (this.detail()?.id === updated.id) this.detail.set(updated);
  }
  check(source?: string): Promise<void> {
    if (!this.permissions.admin() || this.sources()?.running) return Promise.resolve();
    return this.mutation.run(async () => {
      this.notice.set(''); this.checkResult.set(null);
      try { this.checkResult.set(await this.api.post('/updates/check', CheckResultSchema, source ? { source } : {}, { timeoutMs: 130_000 })); }
      catch (error) { if (error instanceof ApiClientError && error.status === 409) this.notice.set('An update check is already running. Refresh sources to see its progress.'); else throw error; }
      finally { await this.load(); }
    });
  }
}
