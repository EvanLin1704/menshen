#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
export PATH="$HOME/.local/bin:$PATH"
walk() { echo "=== walk $*"; (cd "$T" && node walk.mjs "$@") | tail -c 1200; echo; }
traffic() { echo "=== traffic $*"; bash "$T/traffic.sh" "$@"; }
retry() {
    local deadline=$(( $(date +%s) + $1 )); shift
    until "$@" 2> /dev/null; do (( $(date +%s) < deadline )) || { "$@"; return 1; }; sleep 3; done
}
cleanup() { echo "=== cleanup"; net_down; docker rm -f npc-t27-upstream > /dev/null 2>&1 || true; }
trap cleanup EXIT
cd "$REPO"
export PUID=$(id -u) PGID=$(id -g)
"${compose[@]}" up -d > "$LOGS/up.log" 2>&1
for i in $(seq 1 40); do curl -fsS http://127.0.0.1:18081/healthz > "$LOGS/healthz.json" 2>/dev/null && break; sleep 1; done
grep -q '"crowdsec":{"running":true' "$LOGS/healthz.json" || fail "stack not healthy: $(cat "$LOGS/healthz.json")"
pass "stack up, crowdsec running"
upstream_up; net_up; login
export T27_HOST=t27.acceptance.test
if ! ID=$(host_id_by_name "$T27_HOST" 2>/dev/null); then
    body='{"domainNames":["t27.acceptance.test"],"forwardScheme":"http","forwardHost":"host.docker.internal","forwardPort":18099,"certificateId":null,"sslForced":false,"http3":false,"hstsEnabled":false,"hstsSubdomains":false,"allowWebsocketUpgrade":false,"blockExploits":false,"cachingEnabled":false,"accessListId":null,"advancedConfig":"","enabled":true,"locations":[]}'
    api POST /proxy-hosts "$body" > "$LOGS/host-create.json"; ID=$(bun -e 'console.log((await Bun.stdin.json()).item.id)' < "$LOGS/host-create.json")
fi
echo "host id $ID"
api POST /users '{"email":"viewer@example.test","name":"Viewer","password":"npc-viewer-password-123","role":"viewer","isDisabled":false}' > "$LOGS/viewer.json" 2>&1 || echo "viewer user exists or creation failed: $(head -c 200 "$LOGS/viewer.json")"
if ! api GET '/certificates?perPage=200' | grep -q '"T27 admin"'; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -keyout "$T/admin-key.pem" -out "$T/admin-cert.pem" -days 30 -subj "/CN=admin.test" -addext "subjectAltName=DNS:admin.test" -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=serverAuth" 2> /dev/null
    cert_body=$(bun -e 'console.log(JSON.stringify({provider:"custom",name:"T27 admin",certificatePem:await Bun.file(process.argv[1]).text(),privateKeyPem:await Bun.file(process.argv[2]).text()}))' "$T/admin-cert.pem" "$T/admin-key.pem")
    api POST /certificates "$cert_body" > "$LOGS/admin-cert.json"; rm -f "$T/admin-key.pem"
fi
if [[ -z ${T27_RESUME:-} ]]; then
walk pages
walk captcha-keys
walk host-security "$ID" '{"wafMode":"block","wafRemediation":"captcha","rateLimitPreset":"strict","headerPreset":"strict"}'
traffic strict-headers; traffic burst; traffic captcha-page
fi
if [[ ${T27_RESUME:-0} != 2 ]]; then
walk host-security "$ID" '{"wafRemediation":"ban"}'; traffic expect 403
walk exclude-from-alert "$ID"
if tail -n 1 "$T/../shots/t27/walk.jsonl" | grep -q '"excluded":true'; then traffic expect 200; walk delete-exclusions "$ID"; traffic expect 403; else echo "NOTE: one-click exclusion not offered for the alert rules; using the path exclusion path"; fi
walk path-exclusion "$ID" /; traffic expect 200; walk delete-exclusions "$ID"; traffic expect 403
walk decision 198.18.22.7; retry 40 bash "$T/traffic.sh" benign 403; walk decision-delete 198.18.22.7; retry 40 bash "$T/traffic.sh" benign 200
fi
walk allowlist 198.18.22.7; retry 90 bash "$T/traffic.sh" expect 200; walk allowlist-delete 198.18.22.7; retry 90 bash "$T/traffic.sh" expect 403
walk hub-update
walk geoip
walk trusted-proxies 198.18.22.0/24
walk host-security "$ID" '{"wafMode":"off","geoMode":"deny","geoCountries":["US"]}'
traffic geo 8.8.8.8 403; traffic geo 168.95.1.1 200
walk host-security "$ID" '{"geoMode":"allow","geoCountries":["TW"]}'; traffic geo 8.8.8.8 403; traffic geo 168.95.1.1 200
walk host-security "$ID" '{"geoMode":"off"}'; traffic geo 8.8.8.8 200
GW=$(docker network inspect "$COMPOSE_NETWORK" -f '{{(index .IPAM.Config 0).Gateway}}')
walk admin-host "T27 admin" "127.0.0.1/32,::1/128,$GW/32"
traffic admin-headers; traffic admin-denied
NPC_BASE=https://admin.test:18443 NPC_CHROME_ARGS="--host-resolver-rules=MAP admin.test 127.0.0.1|--ignore-certificate-errors" walk admin-tls
walk viewer viewer@example.test npc-viewer-password-123
echo "T27 ALL PASS"
