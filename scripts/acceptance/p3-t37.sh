#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
set +e
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
login; pass "login"
echo "=== first check after the upgrade (expect ok for every source, no not_modified)"
api POST /updates/check '{}' > "$LOGS/t37-check.json" || true
bun -e 'import {CheckResultSchema} from "./shared/src/index.ts"; const r=CheckResultSchema.parse(await Bun.stdin.json()); const by={}; for (const x of r.results) by[x.status]=(by[x.status]??0)+1; console.log(JSON.stringify(by)); for (const x of r.results.filter(x=>x.error)) console.log(" ", x.name.padEnd(24), x.status, "|", x.error)' < "$LOGS/t37-check.json"
echo "=== nginx open advisory severity after the re-parse (expect CVE-2009-4487 low)"
api GET '/updates/advisories?component=nginx&status=open&perPage=5' | bun -e 'import {AdvisoryPageSchema} from "./shared/src/index.ts"; const p=AdvisoryPageSchema.parse(await Bun.stdin.json()); for (const a of p.items) console.log(" ", a.id, a.severity, a.affected)'
echo "=== second check right after (expect not_modified for the ETag sources again)"
api POST /updates/check '{"source":"nginx.advisories"}' | bun -e 'import {CheckResultSchema} from "./shared/src/index.ts"; const r=CheckResultSchema.parse(await Bun.stdin.json()); for (const x of r.results) console.log(" ", x.name, x.status)'
echo "=== policy toggle reaches the auto-apply scheduler at once"
before=$(bun -e 'import { Database } from "bun:sqlite"; const db = new Database("data/npc.sqlite", { readonly: true }); console.log(db.query("select count(*) as n from audit_log where action = \"updates.auto_apply.cloudflare\"").all()[0].n)')
api PATCH /settings '{"updates":{"autoApply":{"hubRules":true,"geoip":true,"cloudflare":false}}}' > /dev/null; sleep 2
t0=$(date +%s%N); api PATCH /settings '{"updates":{"autoApply":{"hubRules":true,"geoip":true,"cloudflare":true}}}' > /dev/null
for i in $(seq 1 40); do n=$(bun -e 'import { Database } from "bun:sqlite"; const db = new Database("data/npc.sqlite", { readonly: true }); console.log(db.query("select count(*) as n from audit_log where action = \"updates.auto_apply.cloudflare\"").all()[0].n)'); [ "$n" -gt "$before" ] && break; sleep 0.5; done
echo "cloudflare job after the toggle: $(( ($(date +%s%N) - t0) / 1000000 )) ms (rows before $before, after $n)"
bun -e 'import { Database } from "bun:sqlite"; const db = new Database("data/npc.sqlite", { readonly: true }); for (const r of db.query("select ts, action, summary, diff from audit_log where action = \"updates.auto_apply.cloudflare\" order by id desc limit 1").all()) console.log("AUDIT", JSON.stringify(r));'
echo "T3.7 REAL-STACK CHECK DONE"
