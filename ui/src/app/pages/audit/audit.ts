import { MessageCatalog } from '../../core/i18n/catalog';
import { I18nService, TranslatePipe, LocaleDatePipe, message } from '../../core/i18n/i18n';
import type { TranslationKey } from '../../core/i18n/i18n';
import { JsonPipe } from '@angular/common';
import { ChangeDetectionStrategy, Component, computed, inject, signal, viewChild } from '@angular/core';
import { FormControl, FormGroup, ReactiveFormsModule } from '@angular/forms';
import { AuditPageSchema, AuditQuerySchema, auditActions, auditObjectTypes, z } from '@npc/shared';
import type { AuditEntry } from '@npc/shared';
import { ApiClient } from '../../core/api/api-client';
import { ActionState } from '../../core/forms/action-state';
import { fieldError, zodValidator } from '../../core/forms/zod-validator';
import { watchForm } from '../../hosts/form-errors';
import { ButtonComponent } from '../../ui/button/button';
import { DataTableComponent } from '../../ui/data-table/data-table';
import { DialogComponent } from '../../ui/dialog/dialog';
import { IconComponent } from '../../ui/icon/icon';
import { PageHeaderComponent } from '../../ui/page-header/page-header';
import { PaginationComponent } from '../../ui/pagination/pagination';

function query(value: { actor: string; action: string; objectType: string; from: string; to: string }) {
  return Object.fromEntries(Object.entries(value).filter(([, v]) => v !== '').map(([key, v]) =>
    [key, (key === 'from' || key === 'to') && Number.isFinite(Date.parse(v)) ? new Date(v).toISOString() : v]));
}
const auditFormSchema = z.object({ actor: z.string(), action: z.string(), objectType: z.string(), from: z.string(), to: z.string() }).transform((value): unknown => query(value)).pipe(AuditQuerySchema);
const actorTypes: Record<AuditEntry['actorType'], TranslationKey> = { user: 'User', api_token: 'API token', system: 'System' };
const empty = { actor: '', action: '', objectType: '', from: '', to: '' };

@Component({
  selector: 'app-audit', standalone: true,
  imports: [TranslatePipe, ReactiveFormsModule, LocaleDatePipe, JsonPipe, ButtonComponent, DataTableComponent, DialogComponent, IconComponent, PageHeaderComponent, PaginationComponent],
  templateUrl: './audit.html', styleUrl: './audit.css', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class AuditComponent {
  readonly i18n = inject(I18nService);
  readonly heading = { title: 'Audit log', description: 'Every sign-in and change, newest first. Secrets are redacted before they are stored.' } as const satisfies Record<string, TranslationKey>;
  readonly catalog = inject(MessageCatalog);
  readonly actions = auditActions; readonly objectTypes = auditObjectTypes; readonly actorTypes = actorTypes;
  private readonly api = inject(ApiClient);
  readonly state = new ActionState(); readonly errorFor = fieldError;
  readonly items = signal<AuditEntry[]>([]); readonly page = signal(1); readonly total = signal(0);
  readonly selected = signal<AuditEntry | null>(null); readonly filtered = signal(false);
  readonly detail = viewChild.required<DialogComponent>('detail');
  readonly detailTitle = computed(() => message('Audit entry #{id}', { id: this.selected()?.id ?? '' }));
  readonly form = new FormGroup({
    actor: new FormControl('', { nonNullable: true }), action: new FormControl('', { nonNullable: true }),
    objectType: new FormControl('', { nonNullable: true }), from: new FormControl('', { nonNullable: true }), to: new FormControl('', { nonNullable: true }),
  }, { validators: zodValidator(auditFormSchema) });
  private filters: Record<string, string> = {};
  constructor() { watchForm(this.form); void this.load(); }
  filter(): Promise<void> {
    this.form.markAllAsTouched();
    if (this.form.invalid) return Promise.resolve();
    this.filters = query(this.form.getRawValue()); this.filtered.set(Object.keys(this.filters).length > 0);
    return this.load(1);
  }
  clear(): Promise<void> { this.form.reset(empty); this.filters = {}; this.filtered.set(false); return this.load(1); }
  load(page = this.page()): Promise<void> {
    return this.state.run(async () => {
      const params = new URLSearchParams({ ...this.filters, page: String(page), perPage: '50' });
      const result = await this.api.get(`/audit?${params}`, AuditPageSchema);
      this.items.set(result.items); this.page.set(result.page); this.total.set(result.total);
    });
  }
  open(entry: AuditEntry): void { this.selected.set(entry); this.detail().show(); }
  relative(value: string): string { return this.i18n.relative(value); }
}
