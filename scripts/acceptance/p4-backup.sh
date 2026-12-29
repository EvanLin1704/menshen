#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
set +e
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
B=$S/restore-b; BASE_B=http://127.0.0.1:28081/api/v1; JAR_B=$S/cookies-b.txt; PASS_PHRASE='p4-backup-passphrase-2026'
TEMP_EMAIL=temp-admin@example.test; TEMP_PASSWORD='temporary-admin-password-1'
apib() { local method=$1 path=$2 body=${3:-}; local args=(-sS --max-time 90 -X "$method" -b "$JAR_B" -c "$JAR_B" -H "X-CSRF-Token: ${csrf_b:-}"); [[ -n $body ]] && args+=(-H 'Content-Type: application/json' --data-binary "$body"); curl "${args[@]}" "$BASE_B$path"; }
login_b() { rm -f "$JAR_B"; csrf_b=""; apib POST /auth/login "{\"email\":\"$1\",\"password\":\"$2\"}" > "$LOGS/b-login.json"; csrf_b=$(apib GET /session | bun -e 'const s=await Bun.stdin.json(); process.stdout.write(s.csrfToken ?? "")'); [[ -n $csrf_b ]]; }
summary() {
  $1 GET '/proxy-hosts?perPage=100' | bun -e 'const r=await Bun.stdin.json(); process.stdout.write("hosts="+r.total+" ")'
  $1 GET '/certificates?perPage=100' | bun -e 'const r=await Bun.stdin.json(); process.stdout.write("certs="+r.total+" ")'
  $1 GET '/users?perPage=100' | bun -e 'const r=await Bun.stdin.json(); process.stdout.write("users="+(r.items??r).map(u=>u.email).sort().join(",")+" ")'
  $1 GET /notifications/channels | bun -e 'const r=await Bun.stdin.json(); process.stdout.write("channels="+(r.items??[]).map(c=>c.name+(c.hasSecret?"(secret)":"")).join(",")+" ")'
  $1 GET /security/allowlists | bun -e 'const r=await Bun.stdin.json(); const all=(r.items??r).flatMap(l=>l.entries.map(e=>l.name+":"+e.value)); process.stdout.write("allowlist="+all.filter(v=>v.includes("203.0.113.77")).join(",")+" ")'
  $1 GET /settings | bun -e 'const r=await Bun.stdin.json(); console.log("hubHour="+r.updates.hubHour+" geoip="+r.security.geoip.enabled)'
}
login; pass "login A"
echo "=== A: add a dummy Telegram channel and an allowlist entry, then summarise"
LIST=$(api GET /security/allowlists | bun -e 'const r=await Bun.stdin.json(); console.log((r.items??r)[0]?.name ?? "")'); echo "allowlist used: $LIST"
api POST "/security/allowlists/$LIST/entries" '{"value":"203.0.113.77/32","expiresAt":null,"note":"P4 backup test"}' > /dev/null && echo "allowlist entry added"
CH_BODY=$(bun -e 'import {defaultRouting} from "./shared/src/index.ts"; console.log(JSON.stringify({kind:"telegram",name:"P4 backup dummy",enabled:true,config:{chatId:"123456789",threadId:null},secret:"123456789:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",threshold:"low",digestHour:8,quietFrom:null,quietTo:null,routing:defaultRouting}))')
CH_A=$(api POST /notifications/channels "$CH_BODY" | bun -e 'const r=await Bun.stdin.json(); console.log(r.id ?? "")'); echo "channel on A: $CH_A"
echo "A: $(summary api)"
echo "=== A: create the backup"
curl -sS --max-time 120 -X POST -b "$JAR" -c "$JAR" -H "X-CSRF-Token: $csrf" -H 'Content-Type: application/json' --data-binary "{\"currentPassword\":\"$PASSWORD\",\"passphrase\":\"$PASS_PHRASE\"}" -D "$LOGS/backup-headers.txt" -o "$S/backup.npcbak" "$BASE/backup"
grep -iE "^(HTTP|content-type|content-disposition|cache-control)" "$LOGS/backup-headers.txt" | tr -d '\r'
echo "backup file: $(stat -c %s "$S/backup.npcbak") bytes, magic $(head -c 9 "$S/backup.npcbak")"
echo "=== B: a brand-new instance on ports 28080/28443/28081"
rm -rf "$B"; mkdir -p "$B/data"
python3 - "$REPO/compose.yaml" "$B/compose.yaml" <<'PY'
import sys, re
s = open(sys.argv[1]).read()
s = re.sub(r"^\s*build:.*\n", "", s, flags=re.M)
s = s.replace('"80:80"', '"28080:80"').replace('"443:443"', '"28443:443"').replace('"443:443/udp"', '"28443:443/udp"').replace('"81:81"', '"127.0.0.1:28081:81"')
open(sys.argv[2], "w").write(s)
PY
(cd "$B" && PUID=$(id -u) PGID=$(id -g) docker compose -p npc-restore-b up -d 2>&1 | tail -1)
for i in $(seq 1 60); do curl -sf -m 2 http://127.0.0.1:28081/healthz > /dev/null && break; sleep 2; done
apib POST /setup "{\"email\":\"$TEMP_EMAIL\",\"name\":\"Temporary\",\"password\":\"$TEMP_PASSWORD\"}" > "$LOGS/b-setup.json"; login_b "$TEMP_EMAIL" "$TEMP_PASSWORD" && pass "B: temporary admin created and logged in"
echo "B before restore: $(summary apib)"
echo "=== B: wrong passphrase is refused"
curl -sS --max-time 120 -X POST -b "$JAR_B" -H "X-CSRF-Token: $csrf_b" -F "file=@$S/backup.npcbak" -F "currentPassword=$TEMP_PASSWORD" -F "passphrase=wrong-passphrase-123" -w ' HTTP %{http_code}\n' "$BASE_B/backup/restore"
echo "=== B: a flipped byte is refused"
cp "$S/backup.npcbak" "$S/backup-flipped.npcbak"; printf '\x00' | dd of="$S/backup-flipped.npcbak" bs=1 seek=4000 conv=notrunc 2>/dev/null
curl -sS --max-time 120 -X POST -b "$JAR_B" -H "X-CSRF-Token: $csrf_b" -F "file=@$S/backup-flipped.npcbak" -F "currentPassword=$TEMP_PASSWORD" -F "passphrase=$PASS_PHRASE" -w ' HTTP %{http_code}\n' "$BASE_B/backup/restore"
echo "=== B: restore"
t0=$(date +%s)
curl -sS --max-time 120 -X POST -b "$JAR_B" -H "X-CSRF-Token: $csrf_b" -F "file=@$S/backup.npcbak" -F "currentPassword=$TEMP_PASSWORD" -F "passphrase=$PASS_PHRASE" -w ' HTTP %{http_code}\n' "$BASE_B/backup/restore"
sleep 5; for i in $(seq 1 90); do up=$(curl -sf -m 2 http://127.0.0.1:28081/healthz | bun -e 'const h=await Bun.stdin.json(); console.log(Math.floor(h.uptimeSeconds))' 2>/dev/null); [[ -n $up && $up -lt 60 ]] && break; sleep 2; done
echo "B back after $(( $(date +%s) - t0 )) s (uptime ${up:-?} s)"
(cd "$B" && docker compose -p npc-restore-b logs --no-color --since 3m npc 2>/dev/null | grep -E '"msg":"(Backup restored|npc started|Restore[^"]*)"' | cut -c1-220)
login_b "$TEMP_EMAIL" "$TEMP_PASSWORD" && echo "UNEXPECTED: the temporary admin still exists" || pass "B: temporary admin gone (users replaced)"
login_b "$EMAIL" "$PASSWORD" && pass "B: the old admin of A logs in"
echo "B after restore: $(summary apib)"
CH_B=$(apib GET /notifications/channels | bun -e 'const r=await Bun.stdin.json(); console.log((r.items??[]).find(c=>c.name==="P4 backup dummy")?.id ?? "")')
apib POST "/notifications/channels/$CH_B/test" '' | bun -e 'const r=await Bun.stdin.json(); console.log("B channel test-send (sealed secret decrypted with the restored master key):", r.ok, "|", r.error)'
(cd "$B" && docker compose -p npc-restore-b exec -T npc /usr/local/sbin/nginx -T 2>/dev/null | grep -cE 'server_name "(t27\.)?acceptance\.test"' | sed 's/^/B nginx -T server_name lines for acceptance hosts: /')
ls -d "$B"/data/backups/pre-restore-* 2>/dev/null | sed 's#.*/#B pre-restore copy: #'
echo "=== cleanup"
(cd "$B" && docker compose -p npc-restore-b down 2>&1 | tail -1)
api DELETE "/notifications/channels/$CH_A" > /dev/null && echo "A: dummy channel removed"
api DELETE "/security/allowlists/$LIST/entries/203.0.113.77%2F32" > /dev/null && echo "A: allowlist entry removed"
echo "P4 BACKUP CHECK DONE"
