#!/usr/bin/env bash
set -uo pipefail
source "$(dirname "$0")/lib.sh"
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
GATEWAY=$(docker network inspect "$COMPOSE_NETWORK" -f '{{(index .IPAM.Config 0).Gateway}}')
login > /dev/null
show() { bun -e 'const t=await Bun.stdin.text(); const pick=[...t.matchAll(/<(title|h1|h2)[^>]*>([^<]*)/g)].map(m=>m[1]+"="+m[2]); console.log(pick.join(" | ") || t.slice(0,200))'; }
docker rm -f npc-t27-upstream > /dev/null 2>&1
echo "=== landing page"
api PATCH /settings '{"nginx":{"defaultSite":{"mode":"landing"}}}' > /dev/null; sleep 2
curl -sS -H 'Host: nothing-configured.example.test' -w '\nHTTP %{http_code}\n' http://127.0.0.1:18080/ > $LOGS/v-landing.html; tail -1 $LOGS/v-landing.html; show < $LOGS/v-landing.html
api PATCH /settings '{"nginx":{"defaultSite":{"mode":"close_444"}}}' > /dev/null
echo "=== upstream down -> nginx 502 page"
curl -sS -H 'Host: acceptance.test' -D $LOGS/v-502.hdr -o $LOGS/v-502.html http://127.0.0.1:18080/; head -1 $LOGS/v-502.hdr; grep -i '^content-type' $LOGS/v-502.hdr; show < $LOGS/v-502.html
echo "=== upstream's own 503 passes through"
bun -e 'Bun.serve({port:18099, hostname:"0.0.0.0", fetch:()=>new Response("upstream-own-503-body\n",{status:503})}); setTimeout(()=>process.exit(0), 6000)' & UP=$!; sleep 1
curl -sS -H 'Host: acceptance.test' -w 'HTTP %{http_code}\n' http://127.0.0.1:18080/; wait $UP
echo "=== ban page (decision on 198.18.22.7)"
net_up; upstream_up
D=$(api POST /security/decisions '{"value":"198.18.22.7","type":"ban","duration":"5m","reason":"T4.8 ban page"}' | bun -e 'console.log((await Bun.stdin.json()).id)')
for i in $(seq 1 15); do code=$(pubcurl acceptance.test -o /dev/null -w '%{http_code}' http://198.18.22.2:80/ 2>/dev/null); [[ $code == 403 ]] && break; sleep 2; done; echo "ban visible after ~$((i * 2)) s (HTTP $code)"
pubcurl acceptance.test -w '\nHTTP %{http_code}\n' http://198.18.22.2:80/ > $LOGS/v-ban.html; tail -1 $LOGS/v-ban.html; show < $LOGS/v-ban.html; grep -c 'lang="en"' $LOGS/v-ban.html | sed 's/^/english sections: /'
api DELETE "/security/decisions/$D" > /dev/null
for i in $(seq 1 15); do code=$(pubcurl acceptance.test -o /dev/null -w '%{http_code}' http://198.18.22.2:80/ 2>/dev/null); [[ $code == 200 ]] && break; sleep 2; done; echo "unban visible after ~$((i * 2)) s (HTTP $code)"
echo "=== captcha with Turnstile test keys"
api PATCH /settings '{"security":{"captcha":{"provider":"turnstile","siteKey":"1x00000000000000000000AA"},"captchaSecretKey":"1x0000000000000000000000000000000AA","trustedProxies":{"manual":["'"$GATEWAY"'/32"],"cloudflare":true}}}' | bun -e 'const r=await Bun.stdin.json(); console.log("settings:", JSON.stringify(r.apply ?? r.status ?? Object.keys(r)).slice(0,160))'
sleep 3
C=$(api POST /security/decisions '{"value":"198.18.22.9","type":"captcha","duration":"5m","reason":"T4.8 captcha"}' | bun -e 'console.log((await Bun.stdin.json()).id)'); sleep 3
curl -sS -H 'Host: acceptance.test' -H 'X-Forwarded-For: 198.18.22.9' -w '\nHTTP %{http_code}\n' http://127.0.0.1:18080/ > $LOGS/v-captcha.html; tail -1 $LOGS/v-captcha.html; show < $LOGS/v-captcha.html; grep -o 'data-sitekey="[^"]*"\|class="cf-turnstile"\|src="https://challenges[^"]*"' $LOGS/v-captcha.html
bun "$(dirname "$0")/p4-captcha.mjs"
echo "=== cleanup"
api DELETE "/security/decisions/$C" > /dev/null
api PATCH /settings '{"security":{"captcha":null,"captchaSecretKey":null,"trustedProxies":{"manual":[],"cloudflare":true}}}' > /dev/null
api GET /settings | bun -e 'const s=await Bun.stdin.json(); console.log("restored:", JSON.stringify({captcha:s.security.captcha, manual:s.security.trustedProxies.manual, site:s.nginx.defaultSite, lang:s.general.language}))'
docker rm -f npc-t27-upstream > /dev/null 2>&1; net_down
