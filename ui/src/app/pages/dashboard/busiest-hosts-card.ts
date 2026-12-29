import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, input } from '@angular/core';
import { RouterLink } from '@angular/router';
import { ButtonComponent } from '../../ui/button/button';
import { CardComponent } from '../../ui/card/card';
import { IconComponent } from '../../ui/icon/icon';

export interface BusiestHost { id: string; name: string; requests: number; share: number; }

@Component({
  selector: 'app-busiest-hosts-card', standalone: true, imports: [TranslatePipe, RouterLink, ButtonComponent, CardComponent, IconComponent],
  template: `<app-card [class.busy]="busy() && loaded()">
    <h2 card-header><app-icon name="globe" />{{ 'Busiest hosts' | t: i18n.language() }}</h2>
    <span card-actions class="faint small">{{ 'Last 24 hours' | t: i18n.language() }}</span>
    <div class="card-stack">
    @if (hosts().length) {
      <ol class="ranking" [attr.aria-label]="'Busiest hosts' | t: i18n.language()">@for (host of hosts(); track host.id) {
        <li><div class="rank-line"><span class="rank-name truncate" [title]="host.name">{{ host.name }}</span><span class="rank-value">{{ '{value1} requests' | t: i18n.language(): {value1: i18n.number(host.requests)} }}</span></div>
          <svg class="bar" viewBox="0 0 100 6" preserveAspectRatio="none" aria-hidden="true"><rect class="track" width="100" height="6" /><rect class="fill" [attr.width]="host.share" height="6" /></svg></li>
      }</ol>
    } @else if (busy()) { <p class="muted" role="status">{{ 'Loading metrics…' | t: i18n.language() }}</p> }
    @else if (!error()) { <div class="empty-mini"><span class="empty-icon"><app-icon name="activity" /></span><span>{{ 'No traffic in the last 24 hours.' | t: i18n.language() }}</span></div> }
    @if (error()) { <div class="callout danger" role="alert"><app-icon name="circle-alert" /><div>{{ (error()) | t: i18n.language() }}</div></div> }
    </div>
    <a card-footer appButton size="sm" variant="ghost" routerLink="/logs"><app-icon name="list" />{{ 'View access log' | t: i18n.language() }}</a>
    <a card-footer appButton size="sm" routerLink="/metrics">{{ 'Open metrics' | t: i18n.language() }}<app-icon name="arrow-right" /></a>
  </app-card>`,
  styleUrl: './cards.css',
  styles: `:host { display: grid; min-width: 0; }
    .ranking { display: grid; gap: 10px; margin: 0; padding: 0; list-style: none; }
    .ranking li { display: grid; gap: 4px; min-width: 0; }
    .rank-line { display: flex; align-items: baseline; justify-content: space-between; gap: var(--space-3); min-width: 0; font-size: var(--font-size-label); }
    .rank-name { min-width: 0; font-weight: 600; }
    .rank-value { flex: 0 0 auto; color: var(--color-muted); font-size: var(--font-size-small); font-variant-numeric: tabular-nums; }
    .bar { width: 100%; height: 6px; border-radius: 3px; overflow: hidden; }
    .bar .track { fill: var(--color-subtle); }
    .bar .fill { fill: var(--color-primary); }
    .empty-mini { display: grid; justify-items: center; gap: var(--space-2); padding: var(--space-4); color: var(--color-muted); font-size: var(--font-size-label); text-align: center; }
    .empty-icon { display: grid; place-items: center; width: 36px; height: 36px; border-radius: 50%; background: var(--color-subtle); color: var(--color-faint); }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class BusiestHostsCardComponent {
  readonly i18n = inject(I18nService);
  readonly hosts = input<readonly BusiestHost[]>([]);
  readonly loaded = input(false);
  readonly busy = input(false);
  readonly error = input('');
}
