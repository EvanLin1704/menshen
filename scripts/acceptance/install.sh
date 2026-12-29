#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
export PATH="$HOME/.bun/bin:$PATH"
cd "$REPO"
unset PUID PGID
IMAGE=${IMAGE:-ghcr.io/evanlin1704/menshen:dev}; PREVIOUS_TAG=${PREVIOUS_TAG:-v0.4.0}
ROOT=$S/install; mkdir -p "$ROOT"
check() { if [[ $2 == "$3" ]]; then echo "PASS $NAME $1: $2"; else echo "FAIL $NAME $1: got $2, want $3"; touch "$W/failed"; fi; }
dc() { docker compose -p "$STACK" --project-directory "$W" -f "$W/compose.yaml" -f "$W/override.yaml" "$@"; }
as_root() { docker run --rm --network none --user 0:0 -v "$W:/w" --entrypoint sh "$BUN_IMAGE" -c "$1"; }
owner() { stat -c '%u:%g' "$W/$1"; }
new_compose() { sed "s#image: .*@@VERSION@@#image: $IMAGE#" release/compose.yaml > "$W/compose.yaml"; }
stack() {
    NAME=$1; PORT=$2; STACK=menshen-install-$1; W=$ROOT/$1; BASE=http://127.0.0.1:$PORT/api/v1; JAR=$W/cookies.txt; LOGS=$W; csrf=""
    mkdir -p "$W"
    cat > "$W/override.yaml" <<YAML
services:
  npc:
    ports: !override ["127.0.0.1:$PORT:81"]
networks:
  default:
    ipam: { config: [{ subnet: $3.0/24 }] }
YAML
}
up() {
    dc up -d > "$W/up.log" 2>&1; check "docker compose up -d" "exit $?" "exit 0"
    for _ in $(seq 1 60); do curl -fsS -m 2 "http://127.0.0.1:$PORT/healthz" 2> /dev/null | grep -q '"lapi":true' && break; sleep 1; done
    check "started" "$(dc ps -a --format '{{.Service}}={{.State}}' | sort | paste -sd ' ') restarts=$(docker inspect "$(dc ps -aq npc)" -f '{{.RestartCount}}')" "init=exited ips=running npc=running restarts=0"
    check "warnings and errors" "$(dc logs --no-log-prefix init npc 2>&1 | grep -cE '"level":"(warn|error)"')" 0
}
account() { api POST /setup "{\"email\":\"$EMAIL\",\"name\":\"Acceptance\",\"password\":\"$PASSWORD\"}" > /dev/null; }

empty() {
    stack empty 28121 198.18.31; new_compose
    check "folder before the start" "$(cd "$W" && ls -d data 2> /dev/null || echo 'no data')" "no data"
    up; check "owner of data" "$(owner data)" 1000:1000; account
    check "one-time step" "$(docker inspect "$(dc ps -aq init)" -f '{{.Config.User}} {{.HostConfig.NetworkMode}} {{.HostConfig.CapDrop}} {{.HostConfig.CapAdd}} {{.HostConfig.ReadonlyRootfs}} {{.State.ExitCode}}' | sed 's/CAP_//g')" "0:0 none [ALL] [CHOWN] true 0"
    dc down > /dev/null 2>&1; up; login; check "second start keeps the account" "$(api GET /session | grep -c "$EMAIL")" 1
}
broken() {
    stack broken 28122 198.18.32; new_compose; as_root 'mkdir -p /w/data/suricata && chown -R 0:0 /w/data'
    check "owner before" "$(owner data)" 0:0; up; check "owner of data" "$(owner data)" 1000:1000
}
custom() {
    stack custom 28123 198.18.33; new_compose; printf 'PUID=1234\nPGID=1235\n' > "$W/.env"
    up; check "owner of data" "$(owner data)" 1234:1235
}
other() {
    stack other 28124 198.18.34; new_compose; as_root 'mkdir /w/data && chown 1001:1001 /w/data && chmod 755 /w/data'
    up; check "owner of data" "$(owner data)" 1000:1000
}
used() {
    stack used 28125 198.18.35; new_compose; as_root 'mkdir /w/data && touch /w/data/npc.sqlite && chown -R 0:0 /w/data'
    dc run --rm init > "$W/init.log" 2>&1; check "step on a folder with data" "exit $?" "exit 0"
    check "owner stays" "$(owner data) $(owner data/npc.sqlite)" "0:0 0:0"
}
upgrade() {
    stack upgrade 28126 198.18.36; mkdir "$W/data"; chmod 700 "$W/data"
    git show "$PREVIOUS_TAG:release/compose.yaml" | sed "s#@@VERSION@@#$PREVIOUS_TAG#" > "$W/compose.yaml"
    dc up -d > "$W/up.log" 2>&1; for _ in $(seq 1 60); do curl -fsS -m 2 "http://127.0.0.1:$PORT/healthz" 2> /dev/null | grep -q '"lapi":true' && break; sleep 1; done
    account; local before; before=$(stat -c '%u:%g %a' "$W/data")
    new_compose; up; login
    check "account after the upgrade from $PREVIOUS_TAG" "$(api GET /session | grep -c "$EMAIL")" 1
    check "data folder unchanged" "$(stat -c '%u:%g %a' "$W/data")" "$before"
}
finish() {
    for name in empty broken custom other used upgrade; do
        stack "$name" 0 198.18.0
        [[ -e $W/compose.yaml ]] && { dc logs --no-color > "$S/logs/install-$name.log" 2>&1; dc down > /dev/null 2>&1; }
        as_root 'rm -rf /w/data' > /dev/null 2>&1; rm -rf "$W"
    done
}
set +e
finish; trap finish EXIT
empty & broken & custom & other & used & upgrade & wait
if compgen -G "$ROOT/*/failed" > /dev/null; then echo "INSTALL FAIL"; exit 1; fi
echo "INSTALL PASS"
