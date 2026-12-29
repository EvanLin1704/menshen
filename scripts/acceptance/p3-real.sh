#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
login; pass "login"
echo "=== LAPI login rate: count watchers/login over the next 180 s (expect about 3, one per minute; was ~36)"
t0=$(date +%s); sleep 180
docker compose -f compose.yaml -f compose.dev.yaml logs --no-color --since 180s npc 2>/dev/null | grep -c "POST /v1/watchers/login" | sed 's/^/logins in 180 s: /'
echo "=== GeoIP boot-gate auto-apply (2–5 min after start)"
for i in $(seq 1 30); do n=$(bun -e 'import { Database } from "bun:sqlite"; const db = new Database("data/npc.sqlite", { readonly: true }); console.log(db.query("select count(*) as n from audit_log where action = \"updates.auto_apply.geoip\"").all()[0].n)'); [ "$n" -ge 1 ] && break; sleep 10; done
bun -e 'import { Database } from "bun:sqlite"; const db = new Database("data/npc.sqlite", { readonly: true }); for (const r of db.query("select ts, action, summary, diff from audit_log where action like \"updates.auto_apply.%\" order by id").all()) console.log("AUDIT", JSON.stringify(r)); for (const r of db.query("select type, severity, title, created_at from events where type like \"data_update%\" order by id").all()) console.log("EVENT", JSON.stringify(r));'
api GET /security/geoip | sed 's/^/geoip: /'; echo
echo "=== full check with the classified errors (anonymous GitHub quota may be hit mid-check: expect the token hint)"
api POST /updates/check '{}' > "$LOGS/t31b-check.json" || true
bun -e 'import {CheckResultSchema} from "./shared/src/index.ts"; const r=CheckResultSchema.parse(await Bun.stdin.json()); const by={}; for (const x of r.results) by[x.status]=(by[x.status]??0)+1; console.log(JSON.stringify(by)); for (const x of r.results.filter(x=>x.error)) console.log(" ", x.name.padEnd(24), x.status.padEnd(8), x.error)' < "$LOGS/t31b-check.json"
echo "=== sources with errors + next check"; api GET /updates/sources | bun -e 'import {IntelSourcesSchema} from "./shared/src/index.ts"; const s=IntelSourcesSchema.parse(await Bun.stdin.json()); for (const x of s.items.filter(x=>x.lastStatus==="failed")) console.log(" ", x.name.padEnd(24), "fails", x.consecutiveFailures, "next", x.nextCheckAt, "|", x.lastError)'
echo "=== warn lines (classified, no URLs)"; docker compose -f compose.yaml -f compose.dev.yaml logs --no-color --since 10m npc 2>/dev/null | grep "Update source check failed" | tail -5 | cut -c1-260
echo "=== not_affected advisories (expect the LuaJIT CVE-2024-25176/7/8)"; api GET '/updates/advisories?status=not_affected&perPage=20' | bun -e 'import {AdvisoryPageSchema} from "./shared/src/index.ts"; const p=AdvisoryPageSchema.parse(await Bun.stdin.json()); console.log("total", p.total); for (const a of p.items) console.log(" ", a.id, a.severity, a.component, a.affected, "status", a.status)'
echo "=== nginx open advisory severity (expect CVE-2009-4487 low)"; api GET '/updates/advisories?component=nginx&status=open&perPage=5' | bun -e 'import {AdvisoryPageSchema} from "./shared/src/index.ts"; const p=AdvisoryPageSchema.parse(await Bun.stdin.json()); for (const a of p.items) console.log(" ", a.id, a.severity, a.affected)'
echo "=== newer releases (expect no nginx 1.31.x, no bouncer rc)"; api GET '/updates/releases?newerOnly=true&perPage=100' | bun -e 'import {ReleasePageSchema} from "./shared/src/index.ts"; const p=ReleasePageSchema.parse(await Bun.stdin.json()); const by=new Map(); for (const r of p.items) { const a=by.get(r.component)??[]; a.push(r.version); by.set(r.component,a); } console.log("total", p.total); for (const [c,v] of by) console.log(" ", c, "->", v.slice(0,5).join(", "), v.length>5?`(+${v.length-5})`:"")'
echo "=== inventory latestVersion for nginx/openssl/bouncer"; api GET /updates/inventory | bun -e 'import {InventorySchema} from "./shared/src/index.ts"; const i=InventorySchema.parse(await Bun.stdin.json()); for (const c of ["nginx","openssl","bouncer","bun"]) { const x=i.items.find(x=>x.component===c); console.log(" ", c, x?.version, "->", x?.latestVersion); }'
echo "=== T3.1c: inventory labels + newer flags (expect @hexagon/base64-style labels, newer only where a newer release exists)"
api GET /updates/inventory > "$LOGS/t31c-inventory.json"
bun -e 'import {InventorySchema} from "./shared/src/index.ts"; const i=InventorySchema.parse(await Bun.file(process.argv[1]).json()); const npm=i.items.filter(x=>x.component.startsWith("npm.")).slice(0,3).map(x=>x.component+" -> "+x.label); const hub=i.items.filter(x=>x.kind==="hub").slice(0,2).map(x=>x.component+" -> "+x.label); console.log("npm labels:", npm.join(" | ")); console.log("hub labels:", hub.join(" | ")); for (const c of ["nginx","openssl","pcre2","zlib","luajit","bouncer","bun","ndk"]) { const x=i.items.find(x=>x.component===c); console.log(" ", c.padEnd(8), x?.version, "->", x?.latestVersion, "newer", x?.newer); } console.log("newer count:", i.items.filter(x=>x.newer).length, "of", i.items.length)' "$LOGS/t31c-inventory.json"
echo "=== T3.1c: outbox recovery on the dummy channel"
CH=$(cat "$LOGS/t36-channel-id" 2>/dev/null || echo 2)
api GET '/notifications/outbox?status=queued&perPage=5' | bun -e 'import {OutboxPageSchema} from "./shared/src/index.ts"; const p=OutboxPageSchema.parse(await Bun.stdin.json()); for (const r of p.items) console.log("  before:", r.id, r.status, "attempts", r.attempts, "next", r.nextAttemptAt)'
ROW=$(api GET '/notifications/outbox?status=queued&perPage=1' | bun -e 'import {OutboxPageSchema} from "./shared/src/index.ts"; const p=OutboxPageSchema.parse(await Bun.stdin.json()); console.log(p.items[0]?.id ?? "")')
if [ -n "$ROW" ]; then
  echo "patching the channel secret (still a dummy token) at $(date -u +%H:%M:%S) UTC"
  api PATCH "/notifications/channels/$CH" '{"secret":"123456789:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"}' > /dev/null && sleep 6
  api GET '/notifications/outbox?perPage=5' | bun -e 'import {OutboxPageSchema} from "./shared/src/index.ts"; const p=OutboxPageSchema.parse(await Bun.stdin.json()); for (const r of p.items) console.log("  after secret update:", r.id, r.status, "attempts", r.attempts, "next", r.nextAttemptAt, "|", r.lastError)'
  echo "manual retry of queued row $ROW"; api POST "/notifications/outbox/$ROW/retry" '' | cut -c1-200; echo; sleep 6
  api GET '/notifications/outbox?perPage=5' | bun -e 'import {OutboxPageSchema} from "./shared/src/index.ts"; const p=OutboxPageSchema.parse(await Bun.stdin.json()); for (const r of p.items) console.log("  after retry:", r.id, r.status, "attempts", r.attempts, "next", r.nextAttemptAt, "|", r.lastError)'
else echo "no queued outbox row to exercise"; fi
echo "T3.1B/T3.1C REAL-STACK CHECK DONE"
