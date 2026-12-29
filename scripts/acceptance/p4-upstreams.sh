#!/usr/bin/env bash
source "$(dirname "$0")/lib.sh"
set +e
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
NETWORK=$COMPOSE_NETWORK
login; pass "login"
mkhost() {
  local body; body=$(host_input 4 | bun -e 'const i=await Bun.stdin.json(); i.domainNames=[process.argv[1]]; i.forwardHost=process.argv[2]; i.forwardPort=Number(process.argv[3]); i.forwardScheme="http"; i.certificateId=null; i.sslForced=false; i.http3=false; i.wafMode="off"; console.log(JSON.stringify(i))' "$1" "$2" "$3")
  api POST /proxy-hosts "$body" | bun -e 'const r=await Bun.stdin.json(); console.error(process.argv[1]+": apply "+(r.apply?.status ?? JSON.stringify(r).slice(0,300))); console.log(r.item?.id ?? "")' "$1"
}
code() { curl -s -m 10 -o /dev/null -w '%{http_code}' -H "Host: $1" http://127.0.0.1:18080/; }
upstream_up
GHOST=$(mkhost ghost.acceptance.test does-not-exist.invalid 80)
SVC=$(mkhost svc.acceptance.test npc-t47-web 8080)
docker compose -f compose.yaml -f compose.dev.yaml exec -T npc /usr/local/sbin/nginx -T 2>/dev/null | grep -E 'npc_upstream_proxy_('"$GHOST"'|'"$SVC"')|^resolver' | sort -u | head -6
echo "with the service container absent: ghost=$(code ghost.acceptance.test) svc=$(code svc.acceptance.test) t27=$(code t27.acceptance.test)"
echo "=== start the upstream container on the compose network after the host exists"
mkdir -p "$T/www47"; printf 'npc-t47-web\n' > "$T/www47/index.html"
docker rm -f npc-t47-web > /dev/null 2>&1
httpd=$(bun server/src/nginx/probes/httpd.ts "$T/helper")
docker run -d --name npc-t47-web --network "$NETWORK" --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$T/www47:/www:ro" -v "$httpd:/usr/local/bin/busybox:ro" "$ALPINE_IMAGE" /usr/local/bin/busybox httpd -f -p 8080 -h /www > /dev/null && echo "npc-t47-web started"
for i in $(seq 1 20); do c=$(code svc.acceptance.test); [ "$c" = 200 ] && break; sleep 3; done
echo "service container up: svc=$c after ~$((i*3)) s (body: $(curl -s -m 5 -H 'Host: svc.acceptance.test' http://127.0.0.1:18080/))"
echo "=== restart npc with the unresolvable host still configured"
docker compose -f compose.yaml -f compose.dev.yaml restart npc > /dev/null 2>&1
for i in $(seq 1 60); do curl -sf -m 2 http://127.0.0.1:18081/healthz > /dev/null 2>&1 && break; sleep 2; done
curl -s -m 3 http://127.0.0.1:18081/healthz | bun -e 'const h=await Bun.stdin.json(); console.log("after restart: status", h.status, "| nginx running", h.nginx.running, "| uptime", Math.floor(h.uptimeSeconds), "s")'
sleep 3; echo "after restart: ghost=$(code ghost.acceptance.test) svc=$(code svc.acceptance.test) t27=$(code t27.acceptance.test)"
docker compose -f compose.yaml -f compose.dev.yaml logs --no-color --since 2m npc 2>/dev/null | grep -cE "startup failed|host not found in upstream" | sed 's/^/startup failures or unresolved-upstream errors in the last 2 min: /'
echo "=== cleanup"
login; api DELETE "/proxy-hosts/$GHOST" > /dev/null; api DELETE "/proxy-hosts/$SVC" > /dev/null; echo "hosts removed"
docker rm -f npc-t47-web npc-t27-upstream > /dev/null 2>&1; echo "containers removed"
echo "P4 UPSTREAM CHECK DONE"
