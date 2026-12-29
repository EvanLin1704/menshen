#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
# shellcheck source=../versions.env
source "$ROOT/image/versions.env"
: "${PEBBLE_IMAGE:?Pinned Pebble image is required}"
case "$PEBBLE_IMAGE" in ghcr.io/letsencrypt/pebble:*@sha256:*) ;; *) echo 'Pebble must be pinned by digest' >&2; exit 1 ;; esac
test_dir=$(mktemp -d /tmp/npc-t1.3-acme-XXXXXX)
pebble_name="npc-t1-3-pebble-${test_dir##*-}"
lego_container=''
cleanup() {
  result=$?
  if [ "$result" -ne 0 ]; then docker logs "$pebble_name" >&2 2>/dev/null || true; fi
  docker rm -f "$pebble_name" >/dev/null 2>&1 || true
  if [ -n "$lego_container" ]; then docker rm "$lego_container" >/dev/null 2>&1 || true; fi
  rm -rf -- "$test_dir"
  return "$result"
}
trap cleanup EXIT
docker run -d --name "$pebble_name" --network host --read-only --cap-drop ALL \
  --security-opt no-new-privileges --env PEBBLE_VA_ALWAYS_VALID=1 --env PEBBLE_VA_NOSLEEP=1 \
  --env PEBBLE_WFE_NONCEREJECT=0 \
  --mount "type=bind,src=$ROOT/image/scripts/pebble/pebble-config.json,dst=/test/config/npc.json,readonly" \
  "$PEBBLE_IMAGE" -config /test/config/npc.json >/dev/null
docker cp "$pebble_name:/test/certs/pebble.minica.pem" "$test_dir/pebble-ca.pem"
lego_container=$(docker create --entrypoint /usr/local/bin/lego ghcr.io/evanlin1704/menshen:dev --version)
docker cp "$lego_container:/usr/local/bin/lego" "$test_dir/lego"
chmod 700 "$test_dir/lego"
docker rm "$lego_container" >/dev/null
lego_container=''
ready=0
for ((attempt=0; attempt<50; attempt++)); do
  if curl --silent --fail --cacert "$test_dir/pebble-ca.pem" https://127.0.0.1:14000/dir >/dev/null; then ready=1; break; fi
  sleep 0.2
done
if [ "$ready" -ne 1 ]; then echo 'Pebble did not become ready' >&2; exit 1; fi
"$test_dir/lego" --version
cd "$ROOT"
NPC_INTEGRATION=1 NPC_TEST_LEGO="$test_dir/lego" NPC_PEBBLE_CA="$test_dir/pebble-ca.pem" \
  bun test server/src/certs/testing/pebble.test.ts --timeout 120000
docker rm -f "$pebble_name" >/dev/null
rm -rf -- "$test_dir"
trap - EXIT
echo 'Pebble issuance, renewal and cleanup: PASS'
