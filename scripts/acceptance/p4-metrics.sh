#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
set +e
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
login; pass "login"
upstream_up
GHOST_BODY=$(host_input 4 | bun -e 'const i=await Bun.stdin.json(); i.domainNames=["ghost.acceptance.test"]; i.forwardHost="does-not-exist.invalid"; i.forwardPort=80; i.certificateId=null; i.sslForced=false; i.http3=false; i.wafMode="off"; console.log(JSON.stringify(i))')
GHOST=$(api POST /proxy-hosts "$GHOST_BODY" | bun -e 'const r=await Bun.stdin.json(); console.log(r.item?.id ?? "")'); echo "ghost host id $GHOST"
net_up
while [ "$(date -u +%S)" -gt 5 ]; do sleep 1; done
START=$(date -u +%Y-%m-%dT%H:%M:00Z); echo "traffic minute starts $START"
for i in $(seq 1 30); do curl -s -o /dev/null -H 'Host: t27.acceptance.test' http://127.0.0.1:18080/; done
for i in $(seq 1 10); do curl -s -o /dev/null -H 'Host: t27.acceptance.test' http://127.0.0.1:18080/missing-$i; done
for i in $(seq 1 5); do curl -s -o /dev/null -H 'Host: ghost.acceptance.test' http://127.0.0.1:18080/; done
api POST /security/decisions '{"value":"198.18.22.7","duration":"3m","type":"ban","reason":"P4 metrics stopped count"}' > /dev/null; sleep 12
for i in $(seq 1 7); do pubcurl t27.acceptance.test -o /dev/null -w '%{http_code} ' http://198.18.22.2:80/; done; echo
api POST /security/decisions/unban '{"value":"198.18.22.7"}' > /dev/null
echo "sent: t27 30x200 + 10x404 + 7 banned; ghost 5x502"
echo "=== access log for the same minute (nginx JSON log on stdout)"
docker compose -f compose.yaml -f compose.dev.yaml logs --no-color --since 2m npc 2>/dev/null | sed -n 's/^npc-1  | //p' | bun -e '
const start = process.argv[1].slice(0, 16); const counts = {};
for (const line of (await Bun.stdin.text()).split("\n")) { if (!line.startsWith("{\"time_iso8601\"")) continue; let r; try { r = JSON.parse(line); } catch { continue; }
  if (!r.time_iso8601.replace("+00:00","Z").startsWith(start.replace("Z",""))) continue; const k = r.host + " " + Math.floor(r.status/100) + "xx" + (r.status===403?"(403)":""); counts[k] = (counts[k] ?? 0) + 1; }
console.log(JSON.stringify(counts));' "$START"
echo "=== wait for the sampler to store that minute"
sleep $(( 60 - $(date -u +%S) + 70 ))
api GET '/metrics?range=1h' > "$LOGS/metrics-1h.json"
bun -e 'const r=await Bun.file(process.argv[1]).json(); const start=process.argv[2];
console.log("range", r.range, "step", r.stepSeconds, "points", r.points.length, "hosts", r.hosts.map(h=>h.hostId+"="+h.displayName).join(", "));
const p = r.points.find(x => x.bucket.startsWith(start.slice(0,16))); console.log("all hosts, minute", start, "→", JSON.stringify(p));
for (const s of r.summaries.filter(s => s.requests > 0)) console.log("  summary", s.hostId.padEnd(10), s.displayName.padEnd(24), "req", s.requests, "5xx", s.s5xx, "stopped", s.stopped, "bytes", s.bytes, "p95", s.p95Ms, "ms");' "$LOGS/metrics-1h.json" "$START"
api GET "/metrics?range=1h&hostId=proxy:4" | bun -e 'const r=await Bun.stdin.json(); const start=process.argv[1]; const p=r.points.find(x=>x.bucket.startsWith(start.slice(0,16))); console.log("t27 only (proxy:4), minute →", JSON.stringify(p));' "$START"
echo "=== cleanup"
api DELETE "/proxy-hosts/$GHOST" > /dev/null; net_down; docker rm -f npc-t27-upstream > /dev/null 2>&1; echo "removed"
echo "P4 METRICS CHECK DONE"
