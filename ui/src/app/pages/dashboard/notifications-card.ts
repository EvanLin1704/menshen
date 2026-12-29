import { I18nService, TranslatePipe, LocaleDatePipe } from '../../core/i18n/i18n';
import { ChangeDetectionStrategy, Component, inject, signal } from '@angular/core';
import { RouterLink } from '@angular/router';
import { NotificationsStatusSchema } from '@npc/shared';
import type { NotificationsStatus } from '@npc/shared';
import { ApiClient } from '../../core/api/api-client';
import { ActionState } from '../../core/forms/action-state';
import { ButtonComponent } from '../../ui/button/button';
import { CardComponent } from '../../ui/card/card';
import { IconComponent } from '../../ui/icon/icon';

@Component({
  selector: 'app-notifications-card', standalone: true, imports: [TranslatePipe, LocaleDatePipe, RouterLink, ButtonComponent, CardComponent, IconComponent],
  template: `<app-card [class.busy]="state.busy() && status()">
    <h2 card-header><app-icon name="bell" />{{ 'Notifications' | t: i18n.language() }}</h2>
    <button card-actions appButton type="button" variant="ghost" size="sm" iconOnly [disabled]="state.busy()" [attr.aria-label]="'Refresh notifications' | t: i18n.language()" [title]="'Refresh notifications' | t: i18n.language()" (click)="load()"><app-icon name="rotate-cw" /></button>
    <div class="card-stack">
    @if (status(); as status) {
      <div class="state-line">@if (!status.channelsEnabled) { <span class="status warning">{{ 'No channel enabled' | t: i18n.language() }}</span> } @else if (status.failed) { <span class="status danger">{{ 'Some deliveries failed' | t: i18n.language() }}</span> } @else { <span class="status on">{{ 'Active' | t: i18n.language() }}</span> }</div>
      <dl class="kv">
        <dt>{{ 'Channels enabled' | t: i18n.language() }}</dt><dd>{{ i18n.number(status.channelsEnabled) }} / {{ i18n.number(status.channelsTotal) }}</dd>
        <dt>{{ 'Queued / failed' | t: i18n.language() }}</dt><dd>{{ i18n.number(status.queued) }} / <span [class.bad]="status.failed > 0">{{ i18n.number(status.failed) }}</span></dd>
        <dt>{{ 'Last delivery' | t: i18n.language() }}</dt><dd>{{ ((status.lastSentAt | localDate: i18n.language()) ?? 'Never') | t: i18n.language() }}</dd>
        <dt>{{ 'Next digest' | t: i18n.language() }}</dt><dd>{{ ((status.nextDigestAt | localDate: i18n.language()) ?? 'Unscheduled') | t: i18n.language() }}</dd>
      </dl>
      @if (status.lastError) { <div class="callout warning" role="status"><app-icon name="triangle-alert" /><div><strong>{{ 'Last error' | t: i18n.language() }}</strong><span>{{ (status.lastError) | t: i18n.language() }}</span></div></div> }
    } @else if (state.busy()) { <p class="muted" role="status">{{ 'Loading notifications…' | t: i18n.language() }}</p> }
    @if (state.error()) { <div class="callout danger" role="alert"><app-icon name="circle-alert" /><div>{{ (state.error()) | t: i18n.language() }}</div></div> }
    </div>
    <a card-footer appButton size="sm" routerLink="/notifications">{{ 'Notification channels' | t: i18n.language() }}<app-icon name="arrow-right" /></a>
  </app-card>`,
  styleUrl: './cards.css', styles: ':host { display: grid; min-width: 0; } .bad { color: var(--color-danger); font-weight: 600; }', changeDetection: ChangeDetectionStrategy.OnPush,
})
export class NotificationsCardComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); readonly state = new ActionState(); readonly status = signal<NotificationsStatus | null>(null);
  constructor() { void this.load(); }
  load(): Promise<void> { return this.state.run(async () => {
    try { this.status.set(await this.api.get('/notifications/status', NotificationsStatusSchema)); }
    catch (error) { this.status.set(null); throw error; }
  }); }
}
