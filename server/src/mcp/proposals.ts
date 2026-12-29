import { IdSchema, PROPOSAL_HOURS, PROPOSAL_LIMIT, ProposalChangeSchema, ProposalFailureSchema, ProposalInputSchema, ProposalRiskSchema, ProposalSettingsSchema, ProposalStatusSchema, TimestampSchema, WafExclusionInputSchema, z } from "@npc/shared";
import type { ProposalChange, Settings } from "@npc/shared";
import type { createCertificatesArea } from "../certs";
import type { HostsServices } from "../hosts/service";
import { ApiError } from "../hosts/http";
import { CreatedHostSchema, describeIssues } from "../proposals/run";
import { collectRisks } from "../proposals/risks";
import { ProposalRefused } from "../proposals/service";
import type { ProposalCaller, ProposalView, ProposalsArea } from "../proposals/service";
import type { SecurityArea } from "../security/area";
import { redactUri } from "./redact";
import { LIST_LIMIT } from "./schemas";
import { ToolFailure, all, define } from "./tools";
import type { McpTool, Proposer, ToolContext } from "./tools";

export interface ProposalToolServices {
  proposals: Pick<ProposalsArea, "create" | "find" | "cancel">; hosts: HostsServices; certificates: Pick<ReturnType<typeof createCertificatesArea>, "service" | "dns">;
  settings: { read(): Settings }; security: Pick<SecurityArea, "exclusions">;
}
const exclusionInputs = WafExclusionInputSchema.options;
const ExclusionInputSchema = z.discriminatedUnion("kind", [exclusionInputs[0].omit({ note: true }), exclusionInputs[1].omit({ note: true }), exclusionInputs[2].omit({ note: true }), exclusionInputs[3].omit({ note: true })]);
const named = { id: IdSchema, name: z.string().max(200) };
const ChangeOptionsInputSchema = z.strictObject({ proxyHostId: IdSchema.optional().describe("List only the WAF exclusions of this proxy host.") });
const ChangeOptionsOutputSchema = z.strictObject({
  certificates: z.array(z.strictObject({ ...named, domainNames: z.array(z.string().max(253)).max(100), status: z.string().max(20), expiresAt: TimestampSchema.nullable() })).max(LIST_LIMIT),
  certificateRequestsPossible: z.boolean().describe("false: the administrator must first set the ACME e-mail and accept the terms in the web UI."),
  dnsCredentials: z.array(z.strictObject({ ...named, provider: z.string().max(50) })).max(LIST_LIMIT),
  accessLists: z.array(z.strictObject({ ...named, basicAuth: z.boolean(), addressRules: z.number().int().nonnegative() })).max(LIST_LIMIT),
  exclusions: z.array(z.strictObject({ id: IdSchema, proxyHostId: IdSchema, exclusion: ExclusionInputSchema })).max(LIST_LIMIT),
  settings: z.strictObject({ security: ProposalSettingsSchema.shape.security.unwrap().required(), accessLog: ProposalSettingsSchema.shape.accessLog.unwrap().required(), autoUpdate: ProposalSettingsSchema.shape.autoUpdate.unwrap().required() }),
  truncated: z.boolean(),
});
const ProposalOutputSchema = z.strictObject({
  id: IdSchema, status: ProposalStatusSchema, approvalUrl: z.string().max(600).describe("The administrator approves or rejects here. Always give this address to the administrator. It uses the address this client connects to: with 127.0.0.1 or localhost it opens only on that computer."), expiresAt: TimestampSchema,
  changes: z.array(ProposalChangeSchema).max(PROPOSAL_LIMIT).describe("What would change, computed by Menshen from the current settings."), risks: z.array(ProposalRiskSchema).max(12),
  failure: ProposalFailureSchema.omit({ message: true }).nullable().describe("saved: true means that the settings were stored although the proposal failed."),
  createdHosts: z.array(CreatedHostSchema).max(PROPOSAL_LIMIT),
});
const ReferenceSchema = z.strictObject({ id: IdSchema.describe("Proposal id, as returned by propose_changes.") });

const withoutKeys = (change: ProposalChange): ProposalChange => ({ ...change, fields: change.fields.map((field) =>
  field.name === "healthCheckPath" && typeof field.before === "string" ? { ...field, before: redactUri(field.before) } : field) });

export function createProposalTools(services: ProposalToolServices): McpTool[] {
  const { proposals, hosts, certificates, settings, security } = services;
  const callerOf = ({ principal, proposer }: ToolContext): { caller: ProposalCaller; origin: string } => {
    if (!proposer) throw new ToolFailure("This token may not propose changes.");
    const { origin, ...rest }: Proposer = proposer;
    return { origin, caller: { principal, ...rest } };
  };
  const output = ({ proposal, createdHosts }: ProposalView, origin: string) => {
    const failure = proposal.failure === null ? null : { code: proposal.failure.code, operation: proposal.failure.operation, saved: proposal.failure.saved };
    return { output: { id: proposal.id, status: proposal.status, approvalUrl: `${origin}/ai-assistant/proposals/${proposal.id}`, expiresAt: proposal.expiresAt, changes: proposal.changes.map(withoutKeys),
      risks: collectRisks(proposal.changes.flatMap((change) => change.risks)), failure, createdHosts } };
  };
  const refused = (error: unknown): Error => error instanceof ProposalRefused || error instanceof ApiError ? new ToolFailure(error.message) : error instanceof Error ? error : new Error("Unknown failure");
  const missing = () => new ToolFailure("No such proposal.");

  const options = define({ name: "get_change_options", title: "Options for changes", input: ChangeOptionsInputSchema, output: ChangeOptionsOutputSchema,
    description: "Ids that propose_changes may refer to (certificates, access lists, DNS credentials, WAF exclusions) and the current values of the settings it may change. Call it before proposing.",
    run(input, { principal }) {
      const current = settings.read(), servers = all((query) => certificates.service.list(query, principal)).filter((item) => item.kind === "server");
      const credentials = all((query) => certificates.dns.list(query, principal)), lists = all((query) => hosts.accessLists.list(query, principal));
      const ids = all((query) => hosts.proxy.list(query, principal)).map((host) => host.id).filter((id) => input.proxyHostId === undefined || id === input.proxyHostId);
      if (input.proxyHostId !== undefined && !ids.length) return Promise.reject(new ToolFailure("No such host."));
      const exclusions = ids.flatMap((id) => security.exclusions.list(id));
      return Promise.resolve({ output: {
        certificates: servers.slice(0, LIST_LIMIT).map((item) => ({ id: item.id, name: item.name, domainNames: item.domainNames, status: item.status, expiresAt: item.notAfter })),
        certificateRequestsPossible: current.acme.email !== null && current.acme.tosAcceptedAt !== null,
        dnsCredentials: credentials.slice(0, LIST_LIMIT).map((item) => ({ id: item.id, name: item.name, provider: item.provider })),
        accessLists: lists.slice(0, LIST_LIMIT).map((item) => ({ id: item.id, name: item.name, basicAuth: item.auth.length > 0, addressRules: item.clients.length })),
        exclusions: exclusions.slice(0, LIST_LIMIT).map((item) => ({ id: item.id, proxyHostId: item.proxyHostId,
          exclusion: item.kind === "target" ? { kind: item.kind, ruleId: item.ruleId, target: item.target } : { kind: item.kind, value: item.value } })),
        settings: { security: { paranoiaLevel: current.security.paranoiaLevel, appsecFailureAction: current.security.appsecFailureAction, appsecBodyLimitBytes: current.security.appsecBodyLimitBytes },
          accessLog: current.logs, autoUpdate: current.updates.autoApply },
        truncated: [servers, credentials, lists, exclusions].some((items) => items.length > LIST_LIMIT) } });
    } });
  const propose = define({ name: "propose_changes", title: "Propose changes", input: ProposalInputSchema, output: ProposalOutputSchema, describeInvalid: describeIssues, annotations: { readOnlyHint: false, idempotentHint: false },
    description: `Submits 1–${PROPOSAL_LIMIT} operations as one proposal, checked by Menshen and nginx. It changes nothing: an administrator has to approve it at approvalUrl within ${PROPOSAL_HOURS} hours, all or nothing. Put everything that belongs to one task into one proposal, and unrelated requests into separate ones. An update names only the fields that change. ` +
      "Fields left out of a new host: wafMode detect, enabled and allowWebsocketUpgrade true, sslForced and http3 true exactly when it has a certificate, wafBodyInspection true, wafRemediation ban, headerPreset basic, strictness as set globally, blocking threshold 5, everything else off, empty or none. The returned changes list every other value. " +
      "wafMode detect records WAF matches and blocks nothing; IP bans, access rules and rate limits apply in every mode. A lower wafParanoiaLevel or a higher wafAnomalyThreshold blocks less. Before proposing block for a host in detect, look at list_waf_alerts for it: block stops every request like those recorded there, so tell the administrator which ones. " +
      "rateLimitPreset per visitor address: relaxed 30 requests per second and 50 connections, standard 10 and 20, strict 3 and 10. " +
      "A WAF exclusion applies to the whole host: target stops one rule (ruleId null: every CRS rule) from checking one parameter, rule_id and rule_name turn one rule off, path turns the whole WAF off under that path.",
    async run(input, context) {
      const { caller, origin } = callerOf(context);
      try { return output(await proposals.create(input, caller), origin); } catch (error) { throw refused(error); }
    } });
  const get = define({ name: "get_proposal", title: "Proposal state", input: ReferenceSchema, output: ProposalOutputSchema,
    description: "State of a proposal made with this token. Only the status applied means that the changes are in effect. outdated: something the proposal shows was changed before the approval, so nothing was applied; propose it again.",
    run(input, context) {
      const { caller, origin } = callerOf(context), view = proposals.find(input.id, caller);
      return view ? Promise.resolve(output(view, origin)) : Promise.reject(missing());
    } });
  const cancel = define({ name: "cancel_proposal", title: "Withdraw a proposal", input: ReferenceSchema, output: ProposalOutputSchema.pick({ id: true, status: true }), annotations: { readOnlyHint: false, idempotentHint: true },
    description: "Withdraws a pending proposal made with this token, for example to replace it with a corrected one.",
    run(input, context) {
      try {
        const view = proposals.cancel(input.id, callerOf(context).caller);
        return view ? Promise.resolve({ output: { id: view.proposal.id, status: view.proposal.status } }) : Promise.reject(missing());
      } catch (error) { return Promise.reject(refused(error)); }
    } });
  return [options, propose, get, cancel];
}
