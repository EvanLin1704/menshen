#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
NAME=proposal.acceptance.test; TLS_NAME=proposal-tls.acceptance.test; FAILED=0; TOKENS=(); UPSTREAM=""; PEBBLE=npc-mcp-pebble; ACME_BEFORE=""; CLIENT_IP=198.18.22.7
MCP="${BASE%/api/v1}/mcp"; CA="$REPO/data/ca/pebble-acceptance.pem"; ACCOUNT="$REPO/data/acme/accounts/pebble_14000/acceptance@example.com"
forget_account() { rm -f "$ACCOUNT/acceptance@example.com.key" "$ACCOUNT/account.json"; rmdir "$ACCOUNT" "$(dirname "$ACCOUNT")" 2> /dev/null || true; }
get() { bun -e 'const r=await Bun.stdin.json(); const v=new Function("r", "return " + process.argv[1])(r); console.log(typeof v === "string" ? v : JSON.stringify(v))' "$1"; }
check() { if [[ $2 == "$3" ]]; then echo "PASS $1: $2"; else echo "FAIL $1: got $2, want $3"; FAILED=1; fi; }
mcp() { MCP_TOKEN=$TOKEN bun "$REPO/scripts/acceptance/mcp-call.mjs" "$MCP" "$@"; }
token() {
    local created; created=$(api POST /api-tokens "{\"name\":\"acceptance $1\",\"scopes\":$2,\"expiresAt\":\"$(date -u -d '+1 day' +%Y-%m-%dT%H:%M:%SZ)\"}")
    TOKENS+=("$(get 'r.id' <<< "$created")"); TOKEN=$(get 'r.token' <<< "$created")
}
host_ids() { api GET '/proxy-hosts?perPage=200' | get "r.items.filter((h)=>h.domainNames.some((n)=>n==='$NAME'||n==='$TLS_NAME')).map((h)=>h.id).join(' ')"; }
restore() {
    local id
    for id in $(host_ids); do api DELETE "/proxy-hosts/$id" > /dev/null || true; done
    for id in $(api GET '/certificates?perPage=200' | get "r.items.filter((c)=>c.domainNames.includes('$TLS_NAME')).map((c)=>c.id).join(' ')"); do api DELETE "/certificates/$id" > /dev/null || true; done
    if [[ -n $ACME_BEFORE ]]; then api PATCH /settings "{\"acme\":$ACME_BEFORE}" > /dev/null || true; fi
    api PATCH /settings '{"mcp":{"enabled":false}}' > /dev/null || true
    for id in "${TOKENS[@]}"; do api DELETE "/api-tokens/$id" > /dev/null || true; done
    docker rm -f "$PEBBLE" > /dev/null 2>&1 || true; rm -f "$CA" "$T/pebble.json"; chmod 700 "$T"; forget_account
    if [[ -n $UPSTREAM ]]; then kill "$UPSTREAM" 2> /dev/null || true; fi
    net_down; echo "restored: hosts left [$(host_ids)]"
}
trap restore EXIT
propose() { mcp propose_changes "$1" > "$LOGS/proposal.json"; ID=$(get 'r.id ?? 0' < "$LOGS/proposal.json"); }
state() { api GET "/mcp/proposals/$1" | get "$2"; }
approve() {
    api POST "/mcp/proposals/$1/approve" > "$LOGS/approve.json" || { cat "$LOGS/approve.json"; return 0; }
    for _ in $(seq 1 80); do if [[ $(state "$1" r.status) != applying ]]; then break; fi; sleep 0.5; done
}
visit() { local url args=(); for url in "$@"; do args+=(-o /dev/null "http://198.18.22.2$url"); done; docker run --rm --network "$NET" --ip "$CLIENT_IP" "$CURL_IMAGE" curl --noproxy '*' --max-time 20 -sS -w '%{http_code} ' -H "Host: $NAME" "${args[@]}"; }
SQLI='/search?q=1%27%20OR%20%271%27=%271%27%20--%20'; OTHER='/search?z=1%27%20OR%20%271%27=%271%27%20--%20'

login; net_up
bun -e 'Bun.serve({hostname:"0.0.0.0",port:18099,fetch:()=>new Response("ok")})' & UPSTREAM=$!
api PATCH /settings '{"mcp":{"enabled":true}}' > /dev/null
token reader '["mcp"]'; READER=$TOKEN; check "tools of a query-only token" "$(mcp tools/list | get 'r.tools.filter((t)=>/propos|change/.test(t.name)).length')" 0
token proposer '["mcp","mcp_propose"]'; check "tools of a proposing token" "$(mcp tools/list | get 'r.tools.length')" 12

GENERATION=$(api GET /nginx/status | get 'r.currentGeneration')
propose "{\"title\":\"新增測試網站\",\"reason\":\"驗收\",\"operations\":[{\"type\":\"create_proxy_host\",\"host\":{\"domainNames\":[\"$NAME\"],\"forwardScheme\":\"http\",\"forwardHost\":\"host.docker.internal\",\"forwardPort\":18099,\"wafMode\":\"block\"}}]}"
FIRST=$ID; check "proposal waits" "$(state "$FIRST" r.status)" pending
check "nothing changed yet" "$(host_ids)|$(api GET /nginx/status | get 'r.currentGeneration')|$(docker exec "$NPC_CID" ls /data/nginx | grep -c 'gen-9999' || true)" "|$GENERATION|0"
check "token cannot approve" "$(curl -s -o /dev/null -w '%{http_code}' -X POST -H "Authorization: Bearer $TOKEN" "$BASE/mcp/proposals/$FIRST/approve")" 403
check "no approval without CSRF" "$(curl -s -o /dev/null -w '%{http_code}' -X POST -b "$JAR" "$BASE/mcp/proposals/$FIRST/approve")" 403
approve "$FIRST"; check "approved" "$(state "$FIRST" r.status)" applied
HOST=$(host_ids); check "assistant sees the result" "$(mcp get_proposal "{\"id\":$FIRST}" | get 'r.status')" applied
check "one apply" "$(($(api GET /nginx/status | get 'r.currentGeneration') - GENERATION))" 1
check "in nginx -T" "$(docker exec "$NPC_CID" nginx -T 2> /dev/null | grep -c "server_name.*$NAME" || true)" 1

sleep 3; check "traffic before the exclusion" "$(visit / "$SQLI" "$OTHER")" "200 403 403 "
sleep 7; mcp explain_block "{\"host\":\"$NAME\",\"pathPrefix\":\"/search\",\"minutes\":5}" > "$LOGS/explain.json"
REMEDY=$(get "(()=>{const g=r.groups.find((g)=>g.target==='ARGS:q'); const m=g.remedies[0]; return JSON.stringify({kind:'target',ruleId:m.ruleId,target:m.target})})()" < "$LOGS/explain.json"); echo "remedy: $REMEDY"
propose "{\"title\":\"排除誤判\",\"reason\":\"搜尋框誤判\",\"operations\":[{\"type\":\"add_waf_exclusion\",\"proxyHostId\":$HOST,\"exclusion\":$REMEDY}]}"
check "risk named" "$(state "$ID" 'r.changes[0].risks.join()')" waf_weaker
approve "$ID"; check "exclusion applied" "$(state "$ID" r.status)" applied
sleep 3; check "only that parameter passes" "$(visit / "$SQLI" "$OTHER")" "200 200 403 "
check "explanation knows the exclusion" "$(mcp explain_block "{\"host\":\"$NAME\",\"pathPrefix\":\"/search\",\"minutes\":5}" | get "r.groups.find((g)=>g.target==='ARGS:q').remedies[0].inPlace")" true
check "options name the exclusion" "$(mcp get_change_options "{\"proxyHostId\":$HOST}" | get 'r.exclusions.length + " " + r.exclusions[0].exclusion.target')" "1 ARGS:q"

propose "{\"title\":\"改成僅偵測\",\"reason\":\"\",\"operations\":[{\"type\":\"update_proxy_host\",\"id\":$HOST,\"changes\":{\"wafMode\":\"detect\"}}]}"; STALE=$ID
patch_host "$HOST" '{"wafMode":"off"}' > /dev/null
approve "$STALE"; check "changed in between" "$(state "$STALE" r.status) $(api GET "/proxy-hosts/$HOST" | get r.wafMode)" "outdated off"
propose "{\"title\":\"含錯誤的提案\",\"reason\":\"\",\"operations\":[{\"type\":\"set_host_enabled\",\"kind\":\"proxy\",\"id\":$HOST,\"enabled\":false},{\"type\":\"delete_host\",\"kind\":\"proxy\",\"id\":99999}]}" 2> "$LOGS/refused.txt" || true
check "invalid batch refused as a whole" "$(api GET "/proxy-hosts/$HOST" | get r.enabled) $(cat "$LOGS/proposal.json" "$LOGS/refused.txt" | grep -ci 'operation 2')" "true 1"
propose "{\"title\":\"之後拒絕\",\"reason\":\"\",\"operations\":[{\"type\":\"delete_host\",\"kind\":\"proxy\",\"id\":$HOST}]}"; api POST "/mcp/proposals/$ID/reject" > /dev/null
check "rejected" "$(state "$ID" r.status) $(host_ids)" "rejected $HOST"

forget_account; mkdir -p "$(dirname "$CA")"; sed 's/127\.0\.0\.1:14000/0.0.0.0:14000/' "$REPO/image/scripts/pebble/pebble-config.json" > "$T/pebble.json"; chmod 644 "$T/pebble.json"; chmod 711 "$T"
docker run -d --name "$PEBBLE" --network "$NET" --network-alias pebble --ip 198.18.22.20 --read-only --cap-drop ALL --security-opt no-new-privileges --env PEBBLE_VA_ALWAYS_VALID=1 --env PEBBLE_VA_NOSLEEP=1 \
    --env PEBBLE_WFE_NONCEREJECT=0 --mount "type=bind,src=$T/pebble.json,dst=/test/config/npc.json,readonly" "$PEBBLE_IMAGE" -config /test/config/npc.json > /dev/null
docker cp "$PEBBLE:/test/certs/pebble.minica.pem" "$CA" > /dev/null; chmod 644 "$CA"
ACME_BEFORE=$(api GET /settings | get 'JSON.stringify(r.acme)')
api PATCH /settings "{\"acme\":{\"email\":\"acceptance@example.com\",\"directoryUrl\":\"https://pebble:14000/dir\",\"caBundlePath\":\"/data/ca/$(basename "$CA")\",\"profile\":null,\"tosAcceptedAt\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}}" > /dev/null
propose "{\"title\":\"HTTPS 網站\",\"reason\":\"\",\"operations\":[{\"type\":\"request_certificate\",\"domainNames\":[\"$TLS_NAME\"],\"challenge\":\"http-01\"},{\"type\":\"create_proxy_host\",\"host\":{\"domainNames\":[\"$TLS_NAME\"],\"forwardScheme\":\"http\",\"forwardHost\":\"host.docker.internal\",\"forwardPort\":18099,\"certificateId\":{\"operation\":1}}}]}"
approve "$ID"; check "certificate and host in one proposal" "$(state "$ID" 'r.status + " " + (r.failure?.message ?? "")')" "applied "
check "HTTPS answers" "$(curl -sk --resolve "$TLS_NAME:18443:127.0.0.1" -o /dev/null -w '%{http_code}' "https://$TLS_NAME:18443/")" 200
DELETES=$(for id in $(host_ids); do printf '{"type":"delete_host","kind":"proxy","id":%s},' "$id"; done)
propose "{\"title\":\"清除測試網站\",\"reason\":\"\",\"operations\":[${DELETES%,}]}"; approve "$ID"; check "deleted by proposal" "$(state "$ID" r.status) [$(host_ids)]" "applied []"
check "audit" "$(api GET '/audit?action=mcp.proposal.approve&perPage=1' | get 'r.items[0].actorType ?? r.items[0].actor?.kind ?? "?"')" user
exit "$FAILED"
