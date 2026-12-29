import { Injectable, inject } from '@angular/core';
import { advisoryStatusLabel, auditObjectLabel, auditText, eventText, eventTypeLabel, outboxStatusLabel, severityLabel } from '@npc/shared';
import type { AdvisoryStatus, Event, EventType, OutboxStatus, Severity } from '@npc/shared';
import { I18nService } from './i18n';
import { sourceMessage } from './source-messages';

@Injectable({ providedIn: 'root' })
export class MessageCatalog {
  private readonly i18n = inject(I18nService);
  eventType(type: EventType): string { return eventTypeLabel(type, this.i18n.language()); }
  event(event: Event) {
    const fallback = { title: event.title, body: event.body };
    const text = eventText(event.type, event.data, this.i18n.language(), fallback);
    if (text !== fallback) return text;
    return {
      title: this.i18n.t(sourceMessage(fallback.title) ?? fallback.title),
      body: this.i18n.t(sourceMessage(fallback.body) ?? fallback.body),
    };
  }
  severity(value: Severity): string { return severityLabel(value, this.i18n.language()); }
  advisoryStatus(value: AdvisoryStatus): string { return advisoryStatusLabel(value, this.i18n.language()); }
  outboxStatus(value: OutboxStatus): string { return outboxStatusLabel(value, this.i18n.language()); }
  auditAction(action: string, diff: unknown = null): string { return auditText(action, diff, this.i18n.language()); }
  auditObject(type: string): string { return auditObjectLabel(type, this.i18n.language()); }
}
