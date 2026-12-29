set -euo pipefail
S="${NPC_ACCEPTANCE_DIR:-$HOME/.cache/npc-acceptance}"
T=$S; LOGS=$S/logs; mkdir -p "$LOGS" "$S/shots"; chmod 700 "$S"
REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BASE=http://127.0.0.1:18081/api/v1
JAR=$T/cookies.txt
EMAIL=acceptance@example.test; PASSWORD=npc-acceptance-password-123
set -a; source "$REPO/image/versions.env"; set +a
COMPOSE_NETWORK="$(basename "$REPO")_default"
compose=(docker compose -f "$REPO/compose.yaml" -f "$REPO/compose.dev.yaml")
csrf=""
api() {
    local method=$1 path=$2 body=${3:-}
    local args=(-sS --fail-with-body --max-time 90 -X "$method" -b "$JAR" -c "$JAR" -H "X-CSRF-Token: $csrf")
    if [[ -n $body ]]; then args+=(-H 'Content-Type: application/json' --data-binary "$body"); fi
    curl "${args[@]}" "$BASE$path"
}
login() {
    rm -f "$JAR"
    api POST /auth/login "{\"email\":\"$EMAIL\",\"password\":\"$PASSWORD\"}" > "$LOGS/login.json"
    csrf=$(cd "$REPO" && api GET /session | bun -e 'import {SessionInfoSchema} from "./shared/src/index.ts"; process.stdout.write(SessionInfoSchema.parse(await Bun.stdin.json()).csrfToken)')
}
host_input() {
    cd "$REPO" && api GET "/proxy-hosts/$1" | bun -e 'import {ProxyHostInputSchema} from "./shared/src/index.ts"; const r=await Bun.stdin.json(); const {id,ownerUserId,createdAt,updatedAt,...input}=r; console.log(JSON.stringify(ProxyHostInputSchema.parse(input)))'
}
host_id_by_name() { cd "$REPO" && api GET '/proxy-hosts?perPage=200' | bun -e 'const r=await Bun.stdin.json(); const h=r.items.find(x=>x.domainNames.includes(process.argv[1])); if(!h) process.exit(3); console.log(h.id)' "$1"; }
patch_host() {
    local id=$1 mods=$2 body
    body=$(host_input "$id" | bun -e 'const i=await Bun.stdin.json(); Object.assign(i, JSON.parse(process.argv[1])); console.log(JSON.stringify(i))' "$mods")
    api PATCH "/proxy-hosts/$id" "$body" | bun -e 'const r=await Bun.stdin.json(); console.log(r.apply.status + (r.apply.error ? " " + r.apply.error : ""))'
}
NET=npc-t27-security; NPC_CID=""
net_up() {
    NPC_CID=$("${compose[@]}" ps -q npc)
    docker network inspect "$NET" > /dev/null 2>&1 || docker network create --subnet 198.18.22.0/24 "$NET" > /dev/null
    docker network inspect "$NET" -f '{{range .Containers}}{{.Name}} {{end}}' | grep -q . || docker network connect --ip 198.18.22.2 "$NET" "$NPC_CID"
}
net_down() { NPC_CID=$("${compose[@]}" ps -q npc); docker network disconnect "$NET" "$NPC_CID" > /dev/null 2>&1 || true; docker network rm "$NET" > /dev/null 2>&1 || true; }
pubcurl() { local host=$1; shift; docker run --rm --network "$NET" --ip 198.18.22.7 "$CURL_IMAGE" curl --noproxy '*' --max-time 20 -sS -H "Host: $host" "$@"; }
hostcurl() { curl --max-time 20 -sS "$@"; }
upstream_up() {
    mkdir -p "$T/www" "$T/helper"; printf 'npc-t27-upstream\n' > "$T/www/index.html"
    docker rm -f npc-t27-upstream > /dev/null 2>&1 || true
    local httpd; httpd=$(cd "$REPO" && bun server/src/nginx/probes/httpd.ts "$T/helper")
    docker run -d --name npc-t27-upstream --network host --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --security-opt no-new-privileges \
        -v "$T/www:/www:ro" -v "$httpd:/usr/local/bin/busybox:ro" "$ALPINE_IMAGE" /usr/local/bin/busybox httpd -f -p 18099 -h /www > /dev/null
    for i in $(seq 1 20); do curl -fsS http://127.0.0.1:18099/ > /dev/null 2>&1 && break; sleep 0.5; done
}
pass() { echo "T27 PASS: $*"; }
fail() { echo "T27 FAIL: $*" >&2; exit 1; }
