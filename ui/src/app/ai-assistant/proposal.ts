import { ChangeDetectionStrategy, Component, DestroyRef, ElementRef, computed, inject, signal, viewChild } from '@angular/core';
import { ActivatedRoute, RouterLink } from '@angular/router';
import { ProposalSchema } from '@npc/shared';
import type { Proposal, ProposalChange, ProposalField, ProposalValue } from '@npc/shared';
import { ApiClient, ApiClientError } from '../core/api/api-client';
import type { RequestOptions } from '../core/api/api-client';
import { ActionState } from '../core/forms/action-state';
import { I18nService, LocaleDatePipe, TranslatePipe, message } from '../core/i18n/i18n';
import { BadgeComponent } from '../ui/badge/badge';
import { ButtonComponent } from '../ui/button/button';
import { ConfirmService } from '../ui/confirm/confirm';
import { IconComponent } from '../ui/icon/icon';
import { PageHeaderComponent } from '../ui/page-header/page-header';
import { ProposalCount } from './proposal-count';
import { changeAction, changeLayout, changeSubject, failureConsequence, failureTexts, fieldTexts, hostLink, keepsCertificates, outcomeText, riskList, riskText, riskTexts, sortedRisks, statusTexts } from './proposal-text';
import { ProposalValueComponent } from './proposal-value';

const pollEvery = 2000;
const silent: RequestOptions = { silent: true };

@Component({
  selector: 'app-proposal', standalone: true,
  imports: [RouterLink, LocaleDatePipe, TranslatePipe, BadgeComponent, ButtonComponent, IconComponent, PageHeaderComponent, ProposalValueComponent],
  templateUrl: './proposal.html', styleUrl: './proposal.css', changeDetection: ChangeDetectionStrategy.OnPush,
  host: { '(window:focus)': 'focused()' },
})
export class ProposalComponent {
  readonly i18n = inject(I18nService);
  private readonly api = inject(ApiClient); private readonly confirmation = inject(ConfirmService); private readonly count = inject(ProposalCount);
  readonly id = Number(inject(ActivatedRoute).snapshot.paramMap.get('id'));
  readonly loading = new ActionState(); readonly decision = new ActionState();
  readonly proposal = signal<Proposal | null>(null); readonly missing = signal(false); readonly unreachable = signal(false); readonly announcement = signal('');
  readonly statusTexts = statusTexts; readonly riskTexts = riskTexts; readonly fieldTexts = fieldTexts; readonly failureTexts = failureTexts; readonly failureConsequence = failureConsequence;
  readonly changeAction = changeAction; readonly changeSubject = changeSubject; readonly hostLink = hostLink; readonly keepsCertificates = keepsCertificates; readonly changeLayout = changeLayout; readonly sortedRisks = sortedRisks;
  readonly title = computed(() => this.missing() ? message('AI proposal') : message('AI proposal #{id}', { id: this.id }));
  readonly risky = computed(() => {
    const rank = (change: ProposalChange): number => Math.min(...change.risks.map(risk => riskText(risk).rank));
    return (this.proposal()?.changes ?? []).filter(change => change.risks.length).sort((a, b) => rank(a) - rank(b) || a.operation - b.operation);
  });
  readonly outcome = computed(() => outcomeText(this.proposal()?.status));
  private readonly result = viewChild<ElementRef<HTMLElement>>('result');
  private readonly root = inject<ElementRef<HTMLElement>>(ElementRef);
  private latest = 0; private timer: ReturnType<typeof setTimeout> | undefined; private destroyed = false;

  constructor() {
    inject(DestroyRef).onDestroy(() => { this.destroyed = true; this.latest++; clearTimeout(this.timer); });
    void this.load();
  }

  load(): Promise<void> {
    return this.loading.run(async () => {
      this.missing.set(!Number.isSafeInteger(this.id) || this.id < 1);
      if (this.missing()) return;
      try { await this.read(silent); }
      catch (error) {
        if (!(error instanceof ApiClientError) || error.status !== 404) throw error;
        this.missing.set(true);
      }
    });
  }
  async focused(): Promise<void> {
    if (this.proposal()?.status !== 'pending' || this.decision.busy() || this.loading.busy()) return;
    try { await this.read({ background: true }); } catch { }
  }
  private async read(options: RequestOptions): Promise<void> {
    const request = ++this.latest;
    const proposal = await this.api.get(`/mcp/proposals/${this.id}`, ProposalSchema, options);
    if (request === this.latest) this.show(proposal);
  }
  private show(proposal: Proposal): void {
    const previous = this.proposal();
    this.proposal.set(proposal); this.unreachable.set(false);
    if (previous && previous.status !== proposal.status) {
      this.announcement.set(this.i18n.t(message('Status: {status}', { status: message(statusTexts[proposal.status].label) })));
      void this.count.refresh();
    }
    clearTimeout(this.timer);
    if (proposal.status === 'applying') this.schedule();
  }
  private schedule(): void { this.timer = setTimeout(() => void this.poll(), pollEvery); }
  private async poll(): Promise<void> {
    const request = this.latest + 1;
    try { await this.read(silent); }
    catch (error) {
      if (this.destroyed || request !== this.latest || (error instanceof ApiClientError && error.status === 401)) return;
      this.unreachable.set(true); this.schedule();
    }
  }

  async approve(): Promise<void> {
    const proposal = this.proposal();
    if (proposal?.status !== 'pending' || this.decision.busy()) return;
    const risks = proposal.changes.flatMap(change => change.risks), count = proposal.changes.length;
    const approved = await this.confirmation.ask({
      title: 'Apply all changes?', confirmLabel: 'Apply all', danger: risks.some(risk => riskText(risk).tone === 'danger'),
      message: risks.length ? message('Number of changes: {count}. They take effect right away. Needs attention: {risks}.', { count, risks: riskList(risks, this.i18n) })
        : message('Number of changes: {count}. They take effect right away.', { count }),
    });
    if (approved && !this.destroyed) await this.decide('approve');
  }
  reject(): Promise<void> { return this.decide('reject'); }
  private async decide(decision: 'approve' | 'reject'): Promise<void> {
    await this.decision.run(async () => {
      const request = ++this.latest;
      try {
        const proposal = await this.api.post(`/mcp/proposals/${this.id}/${decision}`, ProposalSchema, undefined, silent);
        if (request === this.latest) this.show(proposal);
      } catch (error) {
        if (error instanceof ApiClientError && error.status !== 401) { try { await this.read(silent); } catch { } }
        if (this.proposal()?.status === 'pending') throw error;
      }
    });
    if (this.destroyed) return;
    setTimeout(() => (this.result()?.nativeElement ?? this.root.nativeElement.querySelector<HTMLElement>(`#proposal-${decision}`))?.focus());
  }

  shown(change: ProposalChange, field: ProposalField): ProposalValue {
    return changeLayout(change.type) === 'removed' ? field.before ?? field.after : field.after;
  }
  jump(operation: number): void {
    const target = this.root.nativeElement.querySelector<HTMLElement>(`#change-${operation}`);
    target?.scrollIntoView?.({ block: 'start' });
    target?.focus({ preventScroll: true });
  }
}
