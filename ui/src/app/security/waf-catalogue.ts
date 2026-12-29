import { ChangeDetectionStrategy, Component, computed, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { WafCatalogueSchema } from '@npc/shared';
import type { WafCatalogue } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { I18nService, LocaleDatePipe, TranslatePipe } from '../core/i18n/i18n';
import { LocalTable } from '../hosts/resource-state';
import { ButtonComponent } from '../ui/button/button';
import { IconComponent } from '../ui/icon/icon';
import { PaginationComponent } from '../ui/pagination/pagination';
import { activeRules, levelCounts, paranoiaLevels, wafCategory } from './waf-categories';

type VirtualPatch = WafCatalogue['virtualPatches'][number];
const byHits = <T extends { name: string; hits24h: number }>(a: T, b: T) => b.hits24h - a.hits24h || a.name.localeCompare(b.name);

@Component({
  selector: 'app-security-waf-catalogue', standalone: true,
  imports: [TranslatePipe, LocaleDatePipe, RouterLink, ButtonComponent, IconComponent, PaginationComponent],
  templateUrl: './waf-catalogue.html', styleUrls: ['./security.css', './waf-catalogue.css'], changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SecurityWafCatalogueComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient);
  readonly loading = new ActionState();
  readonly catalogue = signal<WafCatalogue | null>(null);
  readonly patches = new LocalTable<VirtualPatch>(item => `${item.name} ${item.cves.join(' ')} ${item.description}`, 25);
  readonly levels = levelCounts;
  readonly categories = computed(() => {
    const catalogue = this.catalogue();
    if (!catalogue) return [];
    return catalogue.categories.flatMap(item => {
      const info = wafCategory(item.key);
      return info ? [{ ...item, ...info, active: activeRules(item.rules, catalogue.paranoiaLevel) }] : [];
    });
  });
  readonly totals = computed(() => {
    const catalogue = this.catalogue(), rows = this.categories();
    return {
      active: rows.reduce((sum, row) => sum + row.active, 0),
      installed: rows.reduce((sum, row) => sum + row.rules.pl1 + row.rules.pl2 + row.rules.pl3 + row.rules.pl4, 0),
      hits: rows.reduce((sum, row) => sum + row.hits24h, 0) + (catalogue?.virtualPatches.reduce((sum, row) => sum + row.hits24h, 0) ?? 0) + (catalogue?.genericRules.reduce((sum, row) => sum + row.hits24h, 0) ?? 0),
    };
  });
  readonly genericRules = computed(() => [...this.catalogue()?.genericRules ?? []].sort(byHits));
  constructor() { void this.load(); }

  load(): Promise<void> {
    return this.loading.run(async () => {
      const catalogue = await this.api.get('/security/waf/catalogue', WafCatalogueSchema);
      this.catalogue.set(catalogue); this.patches.replace([...catalogue.virtualPatches].sort(byHits));
    });
  }
  hits(value: number): string { return `${this.catalogue()?.hitsTruncated && value > 0 ? '≥ ' : ''}${this.i18n.number(value)}`; }
  levelText(level: number) { return paranoiaLevels.find(item => item[0] === level)?.[1] ?? ''; }
  shortName(name: string): string { return name.slice(name.indexOf('/') + 1); }
}
