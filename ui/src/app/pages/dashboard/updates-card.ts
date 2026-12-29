import { MessageCatalog } from '../../core/i18n/catalog';
import { I18nService, TranslatePipe, LocaleDatePipe } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { IntelSourcesSchema, InventorySchema, SeveritySchema } from '@npc/shared';
import type { IntelSources, Inventory } from '@npc/shared';
import { ApiClient } from '../../core/api/api-client';
import { ActionState } from '../../core/forms/action-state';
import { ButtonComponent } from '../../ui/button/button';
import { BadgeComponent } from '../../ui/badge/badge';
import { CardComponent } from '../../ui/card/card';
import { IconComponent } from '../../ui/icon/icon';
import { severityTone } from '../../updates/presentation';

@Component({
  selector: 'app-updates-card', standalone: true, imports: [TranslatePipe, LocaleDatePipe, RouterLink, ButtonComponent, BadgeComponent, CardComponent, IconComponent],
  template: `<app-card [class.busy]="state.busy() && (inventory() || sources())">
    <h2 card-header><app-icon name="refresh-cw" />{{ 'Updates' | t: i18n.language() }}</h2>
    <button card-actions appButton type="button" variant="ghost" size="sm" iconOnly [disabled]="state.busy()" [attr.aria-label]="'Refresh updates' | t: i18n.language()" [title]="'Refresh updates' | t: i18n.language()" (click)="load()"><app-icon name="rotate-cw" /></button>
    <div class="card-stack">
    @if (inventory(); as inventory) {
      <div class="card-stack">
        <div class="stack tight"><span class="label">{{ 'Open advisories' | t: i18n.language() }}</span><div class="chips" [attr.aria-label]="'Open advisories' | t: i18n.language()">@for (severity of severities; track severity) { <app-badge [tone]="counts()[severity] ? tone(severity) : 'neutral'">{{ catalog.severity(severity) }} {{ i18n.number(counts()[severity]) }}</app-badge> }</div></div>
        <dl class="kv">
          <dt>{{ 'Releases available' | t: i18n.language() }}</dt><dd>{{ i18n.number(newer().length) }}</dd>
          <dt>{{ 'Last check' | t: i18n.language() }}</dt><dd>@if (sources()) { {{ (lastCheck() | localDate: i18n.language()) ?? ('Never' | t: i18n.language()) }} } @else { — }</dd>
        </dl>
        @if (newer().length) { <ul class="releases" [attr.aria-label]="'Releases available' | t: i18n.language()">@for (item of newer().slice(0, 3); track item.component) { <li><strong>{{ item.label }}</strong><span class="mono">{{ item.version }} → {{ item.latestVersion }}</span></li> }@if (newer().length > 3) { <li class="faint">{{ '{value1} more' | t: i18n.language(): {value1: i18n.number(newer().length - 3)} }}</li> }</ul> }
      </div>
    } @else if (state.busy()) { <p class="muted" role="status">{{ 'Loading updates…' | t: i18n.language() }}</p> }
    @else { <p class="muted">{{ 'Inventory unavailable.' | t: i18n.language() }}</p> }
    @if (state.error()) { <div class="callout danger" role="alert"><app-icon name="circle-alert" /><div>{{ (state.error()) | t: i18n.language() }}</div></div> }
    </div>
    <a card-footer appButton size="sm" routerLink="/updates">{{ 'Updates inventory' | t: i18n.language() }}<app-icon name="arrow-right" /></a>
  </app-card>`,
  styleUrl: './cards.css',
  styles: `:host { display: grid; min-width: 0; }
    .label { color: var(--color-muted); font-size: var(--font-size-small); font-weight: 600; }
    .releases { display: grid; gap: 4px; margin: 0; padding: 0; list-style: none; font-size: var(--font-size-label); }
    .releases li { display: flex; align-items: baseline; justify-content: space-between; gap: var(--space-3); min-width: 0; }
    .releases strong { min-width: 0; overflow: hidden; font-weight: 600; white-space: nowrap; text-overflow: ellipsis; }
    .releases .mono { flex: 0 0 auto; color: var(--color-muted); font-size: 12px; }`, changeDetection: ChangeDetectionStrategy.OnPush,
})
export class UpdatesCardComponent {
  readonly i18n = inject(I18nService);
  readonly catalog = inject(MessageCatalog);
  private readonly api = inject(ApiClient); readonly state = new ActionState(); readonly inventory = signal<Inventory | null>(null); readonly sources = signal<IntelSources | null>(null);
  readonly severities = SeveritySchema.options; readonly tone = severityTone;
  readonly counts = computed(() => (this.inventory()?.items ?? []).reduce((counts, item) => {
    return { critical: counts.critical + item.advisories.critical, high: counts.high + item.advisories.high, medium: counts.medium + item.advisories.medium, low: counts.low + item.advisories.low };
  }, { critical: 0, high: 0, medium: 0, low: 0 }));
  readonly newer = computed(() => this.inventory()?.items.filter(item => item.newer && item.latestVersion !== null) ?? []);
  readonly lastCheck = computed(() => this.sources()?.items.map(item => item.lastCheckedAt).filter((stamp): stamp is string => stamp !== null).sort((a, b) => Date.parse(b) - Date.parse(a))[0] ?? null);
  constructor() { void this.load(); }
  load(): Promise<void> { return this.state.run(async () => {
    const [inventory, sources] = await Promise.allSettled([this.api.get('/updates/inventory', InventorySchema), this.api.get('/updates/sources', IntelSourcesSchema)]);
    this.inventory.set(inventory.status === 'fulfilled' ? inventory.value : null);
    this.sources.set(sources.status === 'fulfilled' ? sources.value : null);
    if (inventory.status === 'rejected' || sources.status === 'rejected') this.state.error.set('Some update data could not be loaded. Refresh to try again.');
  }); }
}
