import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, input, output } from '@angular/core';
import { RouterLink } from '@angular/router';
import type { SecurityStatus } from '@npc/shared';
import { BadgeComponent } from '../../ui/badge/badge';
import { ButtonComponent } from '../../ui/button/button';
import { CardComponent } from '../../ui/card/card';
import { IconComponent } from '../../ui/icon/icon';

@Component({
  selector: 'app-security-card', standalone: true, imports: [TranslatePipe, RouterLink, BadgeComponent, ButtonComponent, CardComponent, IconComponent],
  template: `<app-card [class.busy]="busy() && status()">
    <h2 card-header><app-icon name="shield" />{{ 'Security' | t: i18n.language() }}</h2>
    <button card-actions appButton type="button" variant="ghost" size="sm" iconOnly [disabled]="busy()" [attr.aria-label]="'Refresh security' | t: i18n.language()" [title]="'Refresh security' | t: i18n.language()" (click)="refresh.emit()"><app-icon name="rotate-cw" /></button>
    <div class="card-stack">
    @if (status(); as status) {
      <ul class="checks" [attr.aria-label]="'Security components' | t: i18n.language()">
        <li [title]="status.pid === null ? '' : ('PID {pid} · {count} restarts' | t: i18n.language(): {pid: status.pid, count: i18n.number(status.restarts)})"><span class="status" [class.on]="status.running" [class.danger]="!status.running">CrowdSec</span><small>{{ (status.running ? 'Running' : 'Not running') | t: i18n.language() }}</small></li>
        <li><span class="status" [class.on]="status.lapi" [class.danger]="!status.lapi">{{ 'Local API' | t: i18n.language() }}</span><small>{{ (status.lapi ? 'Ready' : 'Unavailable') | t: i18n.language() }}</small></li>
        <li><span class="status" [class.on]="status.bouncerRegistered" [class.danger]="!status.bouncerRegistered">{{ 'Bouncer' | t: i18n.language() }}</span><small>{{ (status.bouncerRegistered ? 'Registered' : 'Not registered') | t: i18n.language() }}</small></li>
      </ul>
      <dl class="kv">
        <dt>{{ 'WAF mode' | t: i18n.language() }}</dt><dd><span class="modes"><span><b>{{ i18n.number(status.hosts.block) }}</b> {{ 'block' | t: i18n.language() }}</span><span><b>{{ i18n.number(status.hosts.detect) }}</b> {{ 'detect' | t: i18n.language() }}</span><span><b>{{ i18n.number(status.hosts.off) }}</b> {{ 'off' | t: i18n.language() }}</span></span></dd>
        <dt>{{ 'CrowdSec hub' | t: i18n.language() }}</dt><dd><a routerLink="/security/crowdsec">@if (status.hubUpgradableCount) { <app-badge tone="warning">{{ '{value1} upgrades available' | t: i18n.language(): {value1: i18n.number(status.hubUpgradableCount)} }}</app-badge> } @else { {{ 'Up to date' | t: i18n.language() }} }</a></dd>
        <dt>{{ 'GeoIP' | t: i18n.language() }}</dt><dd><a routerLink="/security/visitor-ip" fragment="geoip">@if (status.geoip.enabled && !status.geoip.available) { <app-badge tone="warning">{{ 'Database unavailable' | t: i18n.language() }}</app-badge> } @else { {{ (status.geoip.enabled ? 'Enabled' : 'Disabled') | t: i18n.language() }} }</a></dd>
        <dt>{{ 'Trusted proxies' | t: i18n.language() }}</dt><dd><a routerLink="/security/visitor-ip" fragment="trusted-proxies">{{ '{value1} ranges' | t: i18n.language(): {value1: i18n.number(status.trustedProxiesCount)} }}</a></dd>
      </dl>
    } @else if (busy()) { <p class="muted" role="status">{{ 'Loading security…' | t: i18n.language() }}</p> }
    @if (error()) { <div class="callout danger" role="alert"><app-icon name="circle-alert" /><div>{{ (error()) | t: i18n.language() }}</div></div> }
    </div>
    <a card-footer appButton size="sm" routerLink="/security">{{ 'Security settings' | t: i18n.language() }}<app-icon name="arrow-right" /></a>
  </app-card>`,
  styleUrl: './cards.css',
  styles: `:host { display: grid; min-width: 0; container-type: inline-size; }
    .checks { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); gap: var(--space-2); margin: 0; padding: 0; list-style: none; }
    .checks li { display: grid; gap: 2px; min-width: 0; padding: var(--space-2); border-radius: var(--radius-sm); background: var(--color-subtle); }
    .checks .status { font-size: var(--font-size-label); font-weight: 600; color: var(--color-text); }
    .checks small { padding-left: 14px; overflow: hidden; color: var(--color-muted); white-space: nowrap; text-overflow: ellipsis; }
    .modes { display: inline-flex; flex-wrap: wrap; gap: 2px var(--space-3); }
    .modes b { font-weight: 650; }
    @container (max-width: 340px) { .checks { grid-template-columns: minmax(0, 1fr); gap: 4px; } .checks li { display: flex; align-items: center; justify-content: space-between; padding-block: 6px; } .checks small { padding-left: 0; } }`, changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SecurityCardComponent {
  readonly i18n = inject(I18nService);
  readonly status = input<SecurityStatus | null>(null);
  readonly busy = input(false);
  readonly error = input('');
  readonly refresh = output<void>();
}
