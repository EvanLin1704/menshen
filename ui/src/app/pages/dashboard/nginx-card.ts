import { I18nService, TranslatePipe } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, input } from '@angular/core';
import type { ApplyResult, NginxStatus } from '@npc/shared';
import { RouterLink } from '@angular/router';
import { ButtonComponent } from '../../ui/button/button';
import { CardComponent } from '../../ui/card/card';
import { IconComponent } from '../../ui/icon/icon';

@Component({
  selector: 'app-nginx-card', standalone: true, imports: [TranslatePipe, RouterLink, ButtonComponent, CardComponent, IconComponent],
  template: `<app-card [class.busy]="busy() && status()">
    <h2 card-header><app-icon name="server" />nginx</h2>
    @if (status(); as status) { <span card-actions class="status" [class.on]="status.running" [class.danger]="!status.running">{{ (status.running ? 'Running' : 'Not running') | t: i18n.language() }}</span> }
    <div class="card-stack">
    @if (status(); as status) {
      <div class="figures">
        <div><span>PID</span><strong>{{ status.pid ?? '—' }}</strong></div>
        <div><span>{{ 'Generation' | t: i18n.language() }}</span><strong>{{ status.currentGeneration ?? '—' }}</strong></div>
        <div [class.warn]="status.restarts > 0"><span>{{ 'Restarts' | t: i18n.language() }}</span><strong>{{ i18n.number(status.restarts) }}</strong></div>
      </div>
      @if (status.drift.detected) {
        <div class="callout warning"><app-icon name="triangle-alert" /><div><strong>{{ 'Configuration drift detected' | t: i18n.language() }}</strong>
          <details><summary>{{ '{value1} files differ from the applied generation' | t: i18n.language(): {value1: i18n.number(status.drift.files.length)} }}</summary><ul class="files" [attr.aria-label]="'Files with drift' | t: i18n.language()">@for (file of status.drift.files; track file) { <li><code>{{ file }}</code></li> }</ul></details></div></div>
      } @else { <p class="ok-line"><app-icon name="circle-check" />{{ 'No configuration drift' | t: i18n.language() }}</p> }
      @if (status.lastApply; as apply) {
        <div class="apply" [class.failed]="failed(apply)">
          <div class="apply-head"><app-icon [name]="failed(apply) ? 'circle-alert' : 'circle-check'" /><span class="muted">{{ 'Last apply' | t: i18n.language() }}</span><strong>{{ (apply.status) | t: i18n.language() }}</strong>@if (apply.generationId !== null) { <span class="faint">{{ 'Generation: {value1}' | t: i18n.language(): {value1: apply.generationId} }}</span> }</div>
          @if (apply.error) { <p class="apply-error">{{ (apply.error) | t: i18n.language() }}</p> }
          @if (apply.nginxTestOutput) { <details><summary>{{ 'nginx -t output' | t: i18n.language() }}</summary><pre>{{ apply.nginxTestOutput }}</pre></details> }
        </div>
      } @else { <p class="muted">{{ 'No apply result yet.' | t: i18n.language() }}</p> }
    } @else if (busy()) { <p class="muted" role="status">{{ 'Loading…' | t: i18n.language() }}</p> }
    @if (error()) { <div class="callout danger" role="alert"><app-icon name="circle-alert" /><div><strong>{{ 'nginx status unavailable.' | t: i18n.language() }}</strong><span>{{ (error()) | t: i18n.language() }}</span></div></div> }
    </div>
    <a card-footer appButton size="sm" routerLink="/audit">{{ 'Audit' | t: i18n.language() }}<app-icon name="arrow-right" /></a>
  </app-card>`,
  styleUrls: ['./cards.css', './nginx-card.css'], changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NginxCardComponent {
  readonly i18n = inject(I18nService);
  readonly status = input<NginxStatus | null>(null);
  readonly busy = input(false);
  readonly error = input('');
  failed(apply: ApplyResult): boolean { return apply.status === 'failed' || apply.status === 'rolled_back'; }
}
