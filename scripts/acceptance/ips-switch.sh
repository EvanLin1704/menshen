#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
IMAGE=${IMAGE:-ghcr.io/evanlin1704/menshen:dev}; PREVIOUS=${PREVIOUS:-menshen:v0.3.1}; PREVIOUS_TAG=${PREVIOUS_TAG:-v0.3.1}
PUID=$(id -u); PGID=$(id -g); export PUID PGID
ROOT=$S/ips-switch; mkdir -p "$ROOT"
field() { bun -e 'const r=await Bun.stdin.json(); const v=new Function("r", "return " + process.argv[1])(r); console.log(typeof v === "string" ? v : JSON.stringify(v))' "$1"; }
check() { if [[ $2 == "$3" ]]; then echo "PASS $STACK $1: $2"; else echo "FAIL $STACK $1: got $2, want $3"; touch "$W/failed"; fi; }
dc() { docker compose -p "$STACK" --project-directory "$W" -f "$W/compose.yaml" -f "$W/override.yaml" "$@"; }
new_compose() { sed "s#image: .*@@VERSION@@#image: $IMAGE#" release/compose.yaml > "$W/compose.yaml"; }
old_compose() { git show "$PREVIOUS_TAG:release/compose.yaml" | sed "s#image: .*@@VERSION@@#image: $1#" > "$W/compose.yaml"; }
up() {
    dc "$@" up -d > "$W/up.log" 2>&1 || { cat "$W/up.log"; touch "$W/failed"; }
    ready
}
ready() {
    for _ in $(seq 1 60); do curl -fsS -m 2 "http://127.0.0.1:$PORT/healthz" -o "$W/healthz.json" 2> /dev/null && grep -q '"lapi":true' "$W/healthz.json" && return; sleep 1; done
    dc logs --tail 20 npc; touch "$W/failed"; return 1
}
state() { api GET /security/ips | field '[r.enabled, r.container, r.running].map((v, i) => ["enabled", "container", "running"][i] + "=" + v).join(" ")'; }
until_state() {
    local label=$1 want=$2 limit=$3 started=$SECONDS now
    while now=$(state 2> /dev/null || true); [[ $now != "$want" ]] && (( SECONDS - started < limit )); do sleep 1; done
    check "$label ($((SECONDS - started)) s)" "$now" "$want"
}
processes() { docker top "$(dc ps -q ips)" -o pid,comm | tail -n +2 | awk '{print $2}' | sort | paste -sd ' '; }
stack() {
    STACK=menshen-ips-$1; PORT=$2; SUBNET=$3; W=$ROOT/$1; BASE=http://127.0.0.1:$PORT/api/v1; JAR=$W/cookies.txt; LOGS=$W; csrf=""
    mkdir -p "$W/data"
    cat > "$W/override.yaml" <<YAML
services:
  npc:
    ports: !override ["127.0.0.1:$PORT:81"]
networks:
  default:
    ipam: { config: [{ subnet: $SUBNET.0/24 }] }
YAML
}
setup() { api POST /setup "{\"email\":\"$EMAIL\",\"name\":\"Acceptance\",\"password\":\"$PASSWORD\"}" > /dev/null; login; }
probe() { docker run --rm --network "${STACK}_default" --ip "$SUBNET.$1" "$CURL_IMAGE" curl -s -o /dev/null -m 10 -A npc-ips-switch "http://$(docker inspect "$(dc ps -q npc)" -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'):80/" || true; }
packets() { api GET /security/ips | field 'r.capture.packets ?? 0'; }

fresh() {
    stack fresh 28091 198.18.26; new_compose; up; setup
    check "after docker compose up" "$(state)" "enabled=false container=true running=false"
    check "processes while off" "$(processes)" "npc-ips tini"
    echo "     $STACK memory while off: $(docker stats --no-stream --format '{{.MemUsage}}' "$(dc ps -q ips)")"
    check "owner and mode of data/suricata" "$(stat -c '%g %a' "$W/data/suricata")" "$PGID 2770"
    printf 'alert http any any -> any any (msg:"NPC IPS switch"; flow:established,to_server; http.user_agent; content:"npc-ips-switch"; classtype:web-application-attack; sid:9900002; rev:1;)\n' > "$W/data/suricata/rules/active.rules"
    api PATCH /security/ips '{"enabled":true}' > /dev/null
    until_state "switched on" "enabled=true container=true running=true" 40
    check "rules loaded" "$(api GET /security/ips | field 'r.rules.loaded')" 1
    probe 50; for _ in $(seq 1 30); do api GET /security/decisions | grep -q "$SUBNET.50" && break; sleep 1; done
    check "an alert bans its source" "$(api GET /security/decisions | field 'r.items.map((i)=>i.value + " " + i.type).join()')" "$SUBNET.50 ban"
    docker restart -t 20 "$(dc ps -q npc)" > /dev/null; ready; login
    until_state "on again after npc restarted" "enabled=true container=true running=true" 60
    local before; before=$(packets); probe 51; probe 52; sleep 3
    check "packets seen in the new network" "$(( $(packets) > before ))" 1
    dc restart ips > /dev/null 2>&1; until_state "on again after the ips container restarted" "enabled=true container=true running=true" 40
    api PATCH /security/ips '{"enabled":false}' > /dev/null
    until_state "switched off" "enabled=false container=true running=false" 40
    sleep 2; check "processes after switching off" "$(processes)" "npc-ips tini"
    dc stop ips > /dev/null 2>&1; check "container stopped" "$(state) exit=$(docker inspect "$(dc ps -aq ips)" -f '{{.State.ExitCode}}')" "enabled=false container=false running=false exit=0"
    dc start ips > /dev/null 2>&1; until_state "container started again" "enabled=false container=true running=false" 20
    check "audit" "$(api GET '/audit?perPage=100' | field 'r.items.filter((i)=>i.action === "security.ips.update").length')" 2
}
used() {
    stack used 28092 198.18.27; old_compose "$PREVIOUS"; up --profile ips; setup
    for _ in $(seq 1 60); do dc --profile ips logs ips 2>&1 | grep -q 'Engine started' && break; sleep 1; done
    new_compose; up; login
    until_state "upgrade of an installation that ran the IPS" "enabled=true container=true running=true" 60
}
unused() {
    stack unused 28093 198.18.28; old_compose "$PREVIOUS"; up; setup
    old_compose "$IMAGE"; up; login
    check "new image with the old compose file" "$(state)" "enabled=false container=false running=false"
    new_compose; up; login
    until_state "upgrade of an installation without the IPS" "enabled=false container=true running=false" 20
}
finish() {
    for name in fresh used unused; do
        stack "$name" 0 198.18.0
        [[ -e $W/compose.yaml ]] || continue
        dc --profile ips logs --no-color > "$S/logs/ips-switch-$name.log" 2>&1 || true
        dc --profile ips down > /dev/null 2>&1 || true
        rm -rf "$W"
    done
}
finish; trap finish EXIT
fresh & used & unused & wait
if compgen -G "$ROOT/*/failed" > /dev/null; then echo "IPS SWITCH FAIL"; exit 1; fi
echo "IPS SWITCH PASS"
