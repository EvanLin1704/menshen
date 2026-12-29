#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/../.."
source image/versions.env
export PUID=${PUID:-$(id -u)} PGID=${PGID:-$(id -g)}
compose=(docker compose -f compose.yaml -f compose.dev.yaml)
logs=$(realpath -m "${LOG_DIR:-out/I1/ips}")
mkdir -p "$logs" data
[[ ! -e data/suricata/rules/active.rules ]] || { echo 'Use disposable data with no active.rules' >&2; exit 1; }
[[ -z $("${compose[@]}" ps -q) ]] || { echo 'Stop the dev stack before IPS acceptance' >&2; exit 1; }
cleanup() {
    "${compose[@]}" logs --no-color > "$logs/container.log" 2>&1 || true
    "${compose[@]}" down > "$logs/down.log" 2>&1 || true
}
trap cleanup EXIT
"${compose[@]}" config --format json > "$logs/compose.json"
python3 - "$logs/compose.json" <<'PY'
import json, sys
s = json.load(open(sys.argv[1]))['services']
assert sorted(str(p['published']) for p in s['npc']['ports']) == ['18080','18081','18443','18443']
assert not s['ips'].get('ports')
PY
"${compose[@]}" up -d
npc=$("${compose[@]}" ps -q npc)
ips=$("${compose[@]}" ps -q ips)
for _ in {1..60}; do
    if curl --noproxy '*' -m 2 -fsS http://127.0.0.1:18081/healthz 2> /dev/null | grep -q '"lapi":true'; then break; fi
    sleep 1
done
"${compose[@]}" logs ips > "$logs/idle.log" 2>&1
grep -q 'ips: off, waiting' "$logs/idle.log"
if grep -q 'Engine started' "$logs/idle.log"; then echo 'Suricata runs although the IPS is off' >&2; exit 1; fi
docker run --rm --network none --user "$PUID:$PGID" --read-only --cap-drop ALL --security-opt no-new-privileges \
    -v "$PWD/data/suricata:/data/suricata" "$ALPINE_IMAGE" touch /data/suricata/enabled
for _ in {1..60}; do
    if "${compose[@]}" logs ips 2>&1 | grep -q 'Engine started'; then break; fi
    sleep 1
done
"${compose[@]}" logs ips > "$logs/startup.log" 2>&1
grep -q 'Engine started' "$logs/startup.log"
[[ ! -e data/suricata/rules/active.rules ]]
docker inspect "$npc" "$ips" > "$logs/inspect.json"
python3 - "$logs/inspect.json" "$PGID" <<'PY'
import json,sys
npc, ips = json.load(open(sys.argv[1]))
assert npc['Config']['User'].split(':')[0] != '0'
assert npc['HostConfig']['CapDrop'] == ['ALL'] and not npc['HostConfig']['CapAdd']
h = ips['HostConfig']
assert ips['State']['Running'] and ips['RestartCount'] == 0
assert ips['Config']['User'] == '0:' + sys.argv[2]
assert h['CapDrop'] == ['ALL'] and {c.removeprefix('CAP_') for c in h['CapAdd']} == {'NET_RAW','NET_ADMIN','SYS_NICE'}
assert h['ReadonlyRootfs'] and 'no-new-privileges:true' in h['SecurityOpt']
assert h['NetworkMode'] == 'container:' + npc['Id']
assert set(h['Tmpfs']) == {'/run','/tmp'}
assert [(m['Destination'], m['RW']) for m in ips['Mounts'] if m['Type'] == 'bind'] == [('/data/suricata',True)]
assert len([m for m in ips['Mounts'] if m['Type'] != 'tmpfs']) == 1
PY
docker run --rm --pid "container:$ips" --network none --read-only --cap-drop ALL \
    --security-opt no-new-privileges "$ALPINE_IMAGE" sh -ec \
    'for p in /proc/[0-9]*/comm; do if [ "$(cat "$p")" = Suricata-Main ]; then cat "${p%/comm}/limits"; fi; done' \
    > "$logs/limits.txt"
grep -Eq '^Max file size[[:space:]]+16777216[[:space:]]+16777216' "$logs/limits.txt"

cat > "$logs/socket.js" <<'JS'
const command = process.argv[2];
const timer = setTimeout(() => { console.error("socket timeout"); process.exit(1); }, 30000);
let buffer = "", greeted = false;
await Bun.connect({ unix: "/data/suricata/run/suricata-command.socket", socket: {
  open(socket) { socket.write('{"version":"0.2"}\n'); },
  data(socket, bytes) {
    buffer += new TextDecoder().decode(bytes);
    let result;
    try { result = JSON.parse(buffer); } catch { return; }
    buffer = "";
    if (result.return !== "OK") { console.error(result); process.exit(1); }
    if (!greeted) { greeted = true; socket.write(JSON.stringify({command}) + "\n"); }
    else { console.log(JSON.stringify(result)); clearTimeout(timer); socket.end(); }
  },
  error(_socket, error) { console.error(error); process.exit(1); },
}});
JS
client() {
    docker run --rm --network none --user "$PUID:$PGID" --read-only --cap-drop ALL \
        --security-opt no-new-privileges -v "$PWD/data/suricata:/data/suricata" \
        -v "$logs:/evidence:ro" --entrypoint /usr/local/bin/bun "$BUN_IMAGE" "$@"
}
client /evidence/socket.js ruleset-stats > "$logs/empty-rules.json"
python3 - "$logs/empty-rules.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert sum(x['rules_loaded'] for x in r['message']) == 0, r
PY
client -e 'const path="/data/suricata/rules/active.rules"; if(await Bun.file(path).exists())throw Error("Refusing to overwrite active rules"); await Bun.write(path, "alert http any any -> $HOME_NET any (msg:\"NPC I1 acceptance\"; flow:established,to_server; http.user_agent; content:\"npc-I1-test\"; classtype:web-application-attack; sid:9900001; rev:1;)\n")'
"${compose[@]}" exec -T npc /usr/bin/suricata -T -c /etc/npc/suricata/suricata.yaml > "$logs/validate.log" 2>&1
client /evidence/socket.js reload-rules > "$logs/reload.json"
client /evidence/socket.js ruleset-stats > "$logs/loaded-rules.json"
python3 - "$logs/loaded-rules.json" <<'PY'
import json,sys
r=json.load(open(sys.argv[1]))
assert sum(x['rules_loaded'] for x in r['message']) == 1, r
PY
read -r network address < <(docker inspect "$npc" --format '{{range $n, $v := .NetworkSettings.Networks}}{{$n}} {{$v.IPAddress}}{{end}}')
ready=0
for _ in {1..60}; do
    if docker run --rm --network "$network" "$CURL_IMAGE" curl --noproxy '*' --max-time 5 \
        -fsS "http://$address:81/healthz" > "$logs/healthz.json" 2>/dev/null; then ready=1; break; fi
    sleep 1
done
[[ $ready == 1 ]]
request() {
    docker run --rm --network "$network" "$CURL_IMAGE" curl --noproxy '*' --max-time 20 \
        -fsS -A npc-I1-test "http://$address:81/healthz" > /dev/null
}
request
alert_log() {
    client -e 'for(let n=0;n<200;n++){const f=Bun.file("/data/suricata/log/fast.log"); if(await f.exists()){const log=await f.text();if(log.includes("NPC I1 acceptance")){console.log(log);process.exit(0)}}await Bun.sleep(100)}process.exit(1)'
}
alert_log > "$logs/alert.txt"
cat "$logs/alert.txt"

client -e 'import {openSync,ftruncateSync,closeSync} from "node:fs"; const f=openSync("/data/suricata/log/fast.log","a"); ftruncateSync(f, 8*1024*1024);closeSync(f)'
client -e 'for(let n=0;n<100;n++){if(await Bun.file("/data/suricata/log/fast.log.1").exists())process.exit(0);await Bun.sleep(100)}process.exit(1)'
sleep 1
request
alert_log > "$logs/rotated-alert.txt"
client -e 'for(const name of ["eve.json","stats.log"])if(await Bun.file("/data/suricata/log/"+name).exists())throw Error("Unexpected disk output: "+name)'
"${compose[@]}" exec -T npc /usr/bin/suricata --build-info > "$logs/build-info.txt"
grep -q AF_PACKET "$logs/build-info.txt"
for path in /bin/sh /bin/ash /bin/bash /usr/bin/python /usr/bin/python3; do
    if docker run --rm --entrypoint "$path" ghcr.io/evanlin1704/menshen:dev -c 'exit(0)' >> "$logs/absent-tools.txt" 2>&1; then
        echo "Unexpected runtime interpreter: $path" >&2; exit 1
    fi
done
"${compose[@]}" stop ips
[[ $(docker inspect "$ips" --format '{{.State.ExitCode}}') == 0 ]]
echo "IPS PASS: idle until switched on; empty start; npc UID:GID access; validation/reload; AF_PACKET alert; rotation; caps/mounts; clean stop. Evidence: $logs"
