import { ChangeDetectionStrategy, Component, DestroyRef, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { IpsRulesUpdateSchema, IpsStatusSchema } from '@npc/shared';
import type { IpsRulesUpdate, IpsStatus } from '@npc/shared';
import { ApiClient } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { I18nService, TranslatePipe, message } from '../core/i18n/i18n';
import type { Translation, TranslationKey } from '../core/i18n/i18n';
import { ResourcePermissions } from '../hosts/resource-state';
import { ButtonComponent } from '../ui/button/button';
import { IconComponent } from '../ui/icon/icon';
import { ToastService } from '../ui/toast/toast.service';

type IpsState = 'running' | 'starting' | 'stopping' | 'off' | 'stopped' | 'missing';
const stateLabels: Readonly<Record<IpsState, TranslationKey>> = { running: 'Running', starting: 'Starting…', stopping: 'Stopping…', off: 'Off', stopped: 'Not running', missing: 'Not installed' };
const outcomeLabels: Readonly<Record<IpsRulesUpdate['outcome'], TranslationKey>> = {
  applied: 'IPS rules updated.', unchanged: 'IPS rules are already current.', rolled_back: 'The new IPS rules failed to load; the previous rules were restored.', failed: 'The IPS rules update failed.',
};

@Component({
  selector: 'app-security-ips', standalone: true, imports: [TranslatePipe, RouterLink, ButtonComponent, IconComponent],
  template: `<div class="ips">
  <section class="panel">
    <div class="panel-head">
      <div><h2>{{ 'Network intrusion detection (IPS)' | t: i18n.language() }}</h2><p>{{ 'Suricata watches all traffic to npc, including TCP/UDP streams, with the ET Open rules. Severe alerts become CrowdSec bans on every host and stream.' | t: i18n.language() }}</p></div>
      <div class="actions">
        @if (status(); as status) { <span class="status" [class.on]="state(status) === 'running'" [class.warning]="state(status) === 'stopped' || state(status) === 'starting'" [class.danger]="state(status) === 'missing'">{{ (labels[state(status)]) | t: i18n.language() }}</span> }
        <button appButton type="button" variant="ghost" size="sm" iconOnly [disabled]="loading.busy()" [attr.aria-label]="'Refresh IPS status' | t: i18n.language()" [title]="'Refresh IPS status' | t: i18n.language()" (click)="load()"><app-icon name="rotate-cw" /></button>
      </div>
    </div>
    <div class="panel-body">
      @if (loading.error()) { <div class="callout danger" role="alert"><app-icon name="circle-alert" /><div>{{ (loading.error()) | t: i18n.language() }}</div></div> }
      @if (status(); as status) {
        @if (power.error()) { <div class="callout danger" role="alert"><app-icon name="circle-alert" /><div>{{ (power.error()) | t: i18n.language() }}</div></div> }
        @switch (state(status)) {
          @case ('off') {
            <div class="callout" role="status"><app-icon name="info" /><div>
              <strong>{{ 'The IPS is off.' | t: i18n.language() }}</strong>
              <span>{{ 'It is optional. When on, it needs about 500 MB of extra memory, so use a host with at least 2 GB. The first start downloads the rules and takes about two minutes.' | t: i18n.language() }}</span>
            </div></div>
          }
          @case ('starting') { <div class="callout" role="status"><app-icon name="info" /><div>{{ 'The IPS is starting and loading its rules.' | t: i18n.language() }}</div></div> }
          @case ('stopped') {
            <div class="callout warning" role="status"><app-icon name="triangle-alert" /><div>
              <strong>{{ 'The ips container is not running.' | t: i18n.language() }}</strong>
              <span>{{ 'Use the compose.yaml of this release, then start the container:' | t: i18n.language() }}</span>
              <code class="mono">{{ startCommand }}</code>
            </div></div>
          }
        }
        @if (state(status) === 'missing') { <div class="callout danger" role="status"><app-icon name="circle-alert" /><div>{{ 'This image does not contain Suricata.' | t: i18n.language() }}</div></div> }
        @if (status.enabled) { <div class="stats">
          <div class="stat"><span class="label">{{ 'Rules loaded' | t: i18n.language() }}</span><span class="value">{{ count(status.rules.loaded) }}</span><span class="sub">@if (status.rules.failed) { <span class="danger">{{ '{count} failed' | t: i18n.language(): { count: i18n.number(status.rules.failed) } }}</span> } @else { {{ ruleset }} }</span></div>
          <div class="stat"><span class="label">{{ 'Rules updated' | t: i18n.language() }}</span><span class="value small">{{ status.rules.updatedAt ? i18n.date(status.rules.updatedAt) : ('Never' | t: i18n.language()) }}</span><span class="sub">{{ 'Daily with the hub rules' | t: i18n.language() }}</span></div>
          <div class="stat"><span class="label">{{ 'Packets inspected' | t: i18n.language() }}</span><span class="value">{{ count(status.capture.packets) }}</span><span class="sub">{{ 'Dropped: {count}' | t: i18n.language(): { count: count(status.capture.drops) } }}</span></div>
          <div class="stat"><span class="label">{{ 'IPS alerts in 24 hours' | t: i18n.language() }}</span><span class="value">{{ i18n.number(status.alertsLast24h) }}</span><span class="sub"><a routerLink="/alerts">{{ 'Open alerts' | t: i18n.language() }}</a></span></div>
        </div> }
        @if (status.running) { <p class="meta">{{ 'Suricata {version}, up for {uptime}' | t: i18n.language(): { version: status.version ?? '—', uptime: uptime(status.uptimeSeconds) } }}</p> }
      } @else if (loading.busy()) { <p class="meta" role="status">{{ 'Loading…' | t: i18n.language() }}</p> }
    </div>
    @if (permissions.admin() && status(); as status) {
      <div class="panel-foot">
        @if (result()) { <span class="result" role="status">{{ (result()) | t: i18n.language() }}</span> }
        @if (status.enabled) {
          <button appButton type="button" [disabled]="update.busy()" (click)="updateRules()"><app-icon name="download" />{{ (update.busy() ? 'Updating rules…' : 'Update rules now') | t: i18n.language() }}</button>
          <button appButton type="button" variant="danger" [disabled]="power.busy()" (click)="turn(false)"><app-icon name="power" />{{ 'Turn off the IPS' | t: i18n.language() }}</button>
        } @else {
          <button appButton type="button" variant="primary" [disabled]="power.busy() || !status.installed || !status.container" (click)="turn(true)"><app-icon name="power" />{{ 'Turn on the IPS' | t: i18n.language() }}</button>
        }
      </div>
    }
  </section>
  <section class="panel">
    <div class="panel-head"><h2>{{ 'How it works' | t: i18n.language() }}</h2></div>
    <div class="panel-body notes">
      <p>{{ 'Suricata only watches a copy of the traffic. If it stops or falls behind, your sites and streams keep working.' | t: i18n.language() }}</p>
      <p>{{ 'A priority 1 alert bans the source at once; three different priority 2 alerts within 20 seconds ban it too. Bans last 4 hours and apply to websites and streams.' | t: i18n.language() }}</p>
      <p>{{ 'Bans come from TCP alerts only; UDP alerts are logged. Encrypted traffic (HTTPS, SSH) shows only connection details to the IPS.' | t: i18n.language() }}</p>
    </div>
  </section>
</div>`,
  styles: `:host { display: block; min-width: 0; }
    .ips { display: grid; gap: var(--space-4); }
    .actions { display: flex; align-items: center; gap: var(--space-2); }
    .stat .value.small { font-size: 15px; line-height: 1.6; }
    .stat .sub { color: var(--color-faint); font-size: var(--font-size-small); }
    .stat .danger { color: var(--color-danger); }
    .callout code { display: inline-block; margin-top: var(--space-1); padding: 2px var(--space-2); border-radius: var(--radius-sm); background: var(--color-surface); }
    .meta { color: var(--color-muted); font-size: var(--font-size-small); }
    .panel-foot { flex-wrap: wrap; }
    .result { flex: 1 1 14rem; color: var(--color-muted); font-size: var(--font-size-small); }
    .notes { gap: var(--space-2); color: var(--color-muted); }`,
  changeDetection: ChangeDetectionStrategy.OnPush,
})
export class SecurityIpsComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient);
  private readonly toasts = inject(ToastService);
  readonly permissions = new ResourcePermissions();
  readonly loading = new ActionState(); readonly update = new ActionState(); readonly power = new ActionState();
  readonly status = signal<IpsStatus | null>(null);
  readonly result = signal<Translation | null>(null);
  readonly labels = stateLabels;
  readonly startCommand = 'docker compose up -d'; readonly ruleset = 'ET Open';
  private timer: ReturnType<typeof setTimeout> | undefined; private closed = false;
  constructor() {
    inject(DestroyRef).onDestroy(() => { this.closed = true; clearTimeout(this.timer); });
    void this.load();
  }

  state(status: IpsStatus): IpsState {
    if (!status.installed) return 'missing';
    if (status.running) return status.enabled ? 'running' : 'stopping';
    return !status.container ? 'stopped' : status.enabled ? 'starting' : 'off';
  }
  count(value: number | null): string { return value === null ? '—' : this.i18n.number(value); }
  uptime(seconds: number | null): string {
    if (seconds === null) return '—';
    const days = Math.floor(seconds / 86400), hours = Math.floor(seconds % 86400 / 3600), minutes = Math.floor(seconds % 3600 / 60);
    return this.i18n.t(days ? '{days} d {hours} h' : hours ? '{hours} h {minutes} min' : '{minutes} min', { days, hours, minutes });
  }
  load(): Promise<void> { return this.loading.run(async () => { this.show(await this.api.get('/security/ips', IpsStatusSchema)); }); }
  private show(status: IpsStatus): void {
    this.status.set(status);
    clearTimeout(this.timer);
    if (!this.closed && ['starting', 'stopping'].includes(this.state(status))) this.timer = setTimeout(() => void this.load(), 3000);
  }
  async turn(enabled: boolean): Promise<void> {
    if (!this.permissions.admin()) return;
    let done = false;
    await this.power.run(async () => {
      this.show(await this.api.patch('/security/ips', IpsStatusSchema, { enabled }));
      this.result.set(null); done = true;
      this.toasts.show(message(enabled ? 'IPS turned on.' : 'IPS turned off.'), 'success');
    });
    if (done && enabled) await this.updateRules();
  }
  updateRules(): Promise<void> {
    if (!this.permissions.admin()) return Promise.resolve();
    return this.update.run(async () => {
      const outcome = await this.api.post('/security/ips/rules/update', IpsRulesUpdateSchema, undefined, { timeoutMs: 240_000 });
      const text = outcome.outcome === 'applied' && !outcome.running ? message('IPS rules prepared ({count}); they load when the IPS starts.', { count: this.i18n.number(outcome.count) }) :
        outcome.outcome === 'applied' ? message('IPS rules updated: {count} rules.', { count: this.i18n.number(outcome.count) }) : outcomeLabels[outcome.outcome];
      this.result.set(text);
      this.toasts.show(text, outcome.outcome === 'failed' || outcome.outcome === 'rolled_back' ? 'error' : 'success');
      await this.load();
    });
  }
}
