#!/usr/bin/env bash
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
HOST_ID=${1:-1}; NAME=waf-tuning.acceptance.test; ORIGINAL=$(mktemp); FAILED=0; RULES=()
login; host_input "$HOST_ID" > "$ORIGINAL"
restore() {
    local id
    for id in "${RULES[@]}"; do api DELETE "/proxy-hosts/$HOST_ID/waf-exclusions/$id" > /dev/null || true; done
    api PATCH "/proxy-hosts/$HOST_ID" "$(cat "$ORIGINAL")" | bun -e 'const r=await Bun.stdin.json(); console.log("restored:", r.item.wafMode, r.apply.status)'
    rm -f "$ORIGINAL"; net_down
}
trap restore EXIT
probe() {
    pubcurl "$NAME" -o /dev/null -w '%{http_code}\n' http://198.18.22.2/ --next -H "Host: $NAME" --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' -X PUT http://198.18.22.2/api/item \
        --next -H "Host: $NAME" --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' "http://198.18.22.2/search?q=1%27%20OR%20%271%27=%271%27%20--%20" \
        --next -H "Host: $NAME" --noproxy '*' -sS -o /dev/null -w '%{http_code}\n' "http://198.18.22.2/search?z=1%27%20OR%20%271%27=%271%27%20--%20" | tr '\n' ' '
}
expect() {
    local label=$1 want=$2 code verdict=""
    for code in $(probe); do if [[ $code == 403 ]]; then verdict+="B"; else verdict+="-"; fi; done
    if [[ $verdict == "$want" ]]; then echo "PASS $label: $verdict"; else echo "FAIL $label: got $verdict, want $want"; FAILED=1; fi
}
exclude() { api POST "/proxy-hosts/$HOST_ID/waf-exclusions" "$1" | bun -e 'const r=await Bun.stdin.json(); process.stdout.write(String(r.item.id))'; }
net_up
echo "order: page, PUT, SQL injection in q, SQL injection in z (B = 403)"
patch_host "$HOST_ID" "{\"domainNames\":[\"$NAME\"],\"wafMode\":\"block\",\"wafAnomalyThreshold\":null}"; expect "defaults" "--BB"
RULES+=("$(exclude '{"kind":"target","ruleId":null,"target":"ARGS:q","note":"acceptance"}')"); expect "parameter q excluded" "---B"
api DELETE "/proxy-hosts/$HOST_ID/waf-exclusions/${RULES[0]}" > /dev/null; RULES=()
patch_host "$HOST_ID" "{\"domainNames\":[\"$NAME\"],\"wafMode\":\"block\",\"wafAnomalyThreshold\":100}"; expect "threshold 100" "----"
patch_host "$HOST_ID" "{\"domainNames\":[\"$NAME\"],\"wafMode\":\"block\",\"wafAnomalyThreshold\":null}"; expect "defaults again" "--BB"
exit "$FAILED"
