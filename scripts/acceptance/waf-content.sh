#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
IMAGE=${IMAGE:-ghcr.io/evanlin1704/menshen:dev}; NAME=menshen-waf-content; W=$S/waf-content
BASE=http://127.0.0.1:28105/api/v1; JAR=$W/cookies.txt
cleanup() {
    docker logs "$NAME" > "$LOGS/waf-content.log" 2>&1 || true
    docker rm -f "$NAME" "$NAME-web" > /dev/null 2>&1 || true
    docker network rm "$NAME" > /dev/null 2>&1 || true
    rm -rf "$W"
}
cleanup; trap cleanup EXIT; mkdir -p "$W/data"; cd "$REPO"
cat > "$W/web.mjs" <<'JS'
Bun.serve({ port: 8080, hostname: "0.0.0.0", maxRequestBodySize: 64 * 1024 * 1024, async fetch(request) { return new Response(`upstream ${(await request.arrayBuffer()).byteLength}`); } });
JS
docker network create --subnet 198.18.29.0/24 "$NAME" > /dev/null
docker run -d --name "$NAME-web" --network "$NAME" --ip 198.18.29.11 --user "$(id -u):$(id -g)" --read-only --cap-drop ALL \
    -v "$W/web.mjs:/web.mjs:ro" "$BUN_IMAGE" bun /web.mjs > /dev/null
docker run -d --name "$NAME" --network "$NAME" --ip 198.18.29.2 --user "$(id -u):$(id -g)" --read-only --tmpfs /run --tmpfs /tmp --cap-drop ALL \
    --security-opt no-new-privileges --sysctl net.ipv4.ip_unprivileged_port_start=0 -p 127.0.0.1:28105:81 -v "$W/data:/data" "$IMAGE" > /dev/null
for _ in $(seq 1 60); do curl -fsS -m 2 http://127.0.0.1:28105/healthz 2> /dev/null | grep -q '"lapi":true' && break; sleep 1; done
api POST /setup "{\"email\":\"$EMAIL\",\"name\":\"Acceptance\",\"password\":\"$PASSWORD\"}" > /dev/null; login
api PATCH /settings '{"security":{"trustedProxies":{"manual":["198.18.29.0/24"],"cloudflare":false},"captcha":{"provider":"turnstile","siteKey":"1x00000000000000000000AA"},"captchaSecretKey":"1x0000000000000000000000000000000AA"}}' > /dev/null
host() {
    api POST /proxy-hosts "{\"domainNames\":[\"$1.waf.test\"],\"forwardScheme\":\"http\",\"forwardHost\":\"198.18.29.11\",\"forwardPort\":8080,\"certificateId\":null,\"sslForced\":false,\"http3\":false,\"hstsEnabled\":false,\"hstsSubdomains\":false,\"allowWebsocketUpgrade\":true,\"blockExploits\":false,\"cachingEnabled\":false,\"accessListId\":null,\"advancedConfig\":\"client_max_body_size 0;\",\"enabled\":true,\"locations\":[],\"wafMode\":\"$2\",\"wafRemediation\":\"$3\"}" \
        | bun -e 'const r=await Bun.stdin.json(); if(r.apply?.status!=="applied") throw new Error(JSON.stringify(r.apply))'
}
host block block ban; host detect detect ban; host captcha block captcha
FAILED=0; bun scripts/acceptance/waf-content.mjs 198.18.29.2 "$LOGS/waf-content.json" || FAILED=1
type=$(api GET '/security/decisions?perPage=100' | bun -e 'const r=await Bun.stdin.json(); process.stdout.write(r.items.find(i=>i.value==="47.1.2.1")?.type ?? "none")')
if [[ $type == captcha ]]; then echo "PASS a website with the captcha remediation gets a captcha decision"; else echo "FAIL captcha website: decision $type"; FAILED=1; fi
if docker logs "$NAME" 2>&1 | grep -E 'unable to process (PreEval|OnMatch)|\[emerg\]' | head -3 | grep .; then echo "FAIL hook errors in the log"; FAILED=1; else echo "PASS no hook error in the log"; fi
if [[ $FAILED == 0 ]]; then echo "WAF CONTENT PASS"; else echo "WAF CONTENT FAIL"; fi
exit "$FAILED"
