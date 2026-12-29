import type { Proposal, ProposalChange, ProposalField, ProposalStatus, ProposalSummary } from '@npc/shared';

export const hoursFromNow = (hours: number): string => new Date(Date.now() + hours * 3_600_000).toISOString();
export const fieldOf = (name: ProposalField['name'], before: ProposalField['before'], after: ProposalField['after'], risk: ProposalField['risk'] = null): ProposalField => ({ name, before, after, risk });
export const changeOf = (operation: number, type: ProposalChange['type'], subject: Partial<ProposalChange['subject']>, fields: ProposalField[] = [], more: Partial<ProposalChange> = {}): ProposalChange =>
  ({ operation, type, subject: { kind: 'proxy', id: null, name: 'shop.example', ...subject }, fields, risks: [], keepsAdvancedConfig: false, ...more });

export const proposalFixture: Proposal = {
  id: 12, status: 'pending', title: 'Set up shop.example', reason: 'You asked for it.\nIt runs on 10.0.0.5.', tokenName: 'Laptop',
  createdAt: hoursFromNow(-1), expiresAt: hoursFromNow(23), decidedAt: null, decidedBy: null, finishedAt: null, failure: null,
  changes: [
    changeOf(1, 'request_certificate', { kind: 'certificate' }, [fieldOf('domainNames', null, ['shop.example']), fieldOf('challenge', null, 'http-01')]),
    changeOf(2, 'create_proxy_host', {}, [fieldOf('domainNames', null, ['shop.example'], 'service_exposed'), fieldOf('certificateId', null, { operation: 1 }), fieldOf('wafMode', null, 'detect'), fieldOf('sslForced', null, true)], { risks: ['service_exposed'] }),
    changeOf(3, 'update_proxy_host', { id: 4, name: 'api.example' }, [fieldOf('domainNames', ['api.example', 'old.example'], ['api.example', 'new.example'], 'service_stopped'), fieldOf('wafMode', 'block', 'off', 'waf_off'), fieldOf('accessListId', { id: 2, name: 'Office' }, null, 'access_opened')],
      { risks: ['access_opened', 'service_stopped', 'waf_off'], keepsAdvancedConfig: true }),
    changeOf(4, 'delete_host', { kind: 'stream', id: 9, name: ':3306' }, [fieldOf('incomingPort', 3306, null)], { risks: ['deletes'] }),
  ],
};
export const summaryOf = (id: number, status: ProposalStatus, more: Partial<ProposalSummary> = {}): ProposalSummary => ({
  id, status, title: `Proposal ${id}`, tokenName: 'Laptop', createdAt: hoursFromNow(-2), expiresAt: hoursFromNow(22),
  decidedAt: null, decidedBy: null, finishedAt: status === 'pending' || status === 'applying' ? null : hoursFromNow(-1), operationCount: 1, risks: [], ...more,
});
