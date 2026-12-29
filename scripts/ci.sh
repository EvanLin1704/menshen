#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

for dir in "$HOME/.bun/bin" "$HOME/.local/bin"; do
    if [[ -d $dir && ":$PATH:" != *":$dir:"* ]]; then PATH="$dir:$PATH"; fi
done
export PATH
case ${1:-all} in
    sources) tools=(bun git tar) ;;
    all) tools=(bun node docker python3 git tar) ;;
    *) tools=(bun node docker python3) ;;
esac
for tool in "${tools[@]}"; do
    command -v "$tool" > /dev/null || { echo "ci.sh: $tool is not on PATH" >&2; exit 2; }
done

CI_OUT=$(realpath -m "${CI_OUT:-out/ci}")
export CI_OUT
mkdir -p "$CI_OUT"
image=ghcr.io/evanlin1704/menshen:dev

step() {
    local name=$1 started=$SECONDS rc=0
    shift
    printf '\n### %s\n' "$name"
    "$@" || rc=$?
    if (( rc != 0 )); then
        printf '### FAILED: %s (exit %d, %ds)\n' "$name" "$rc" $((SECONDS - started)) >&2
        exit "$rc"
    fi
    printf '### ok: %s (%ds)\n' "$name" $((SECONDS - started))
}

syft_image() {
    docker run --rm -e SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true \
        -v /var/run/docker.sock:/var/run/docker.sock "$SYFT_IMAGE" \
        "docker:$image" -o cyclonedx-json -q > "$CI_OUT/image.syft.cdx.json"
}

syft_lockfile() {
    docker run --rm -e SYFT_JAVASCRIPT_INCLUDE_DEV_DEPENDENCIES=true \
        -v "$PWD/bun.lock:/src/bun.lock:ro" "$SYFT_IMAGE" \
        file:/src/bun.lock -o cyclonedx-json -q > "$CI_OUT/npm.syft.cdx.json"
}

checks() {
    step 'bun install --frozen-lockfile' bun install --frozen-lockfile
    step 'lint (zero warnings)' bun run lint
    step 'typecheck workspaces' bun run typecheck
    step 'typecheck repository scripts' bun node_modules/typescript/bin/tsc --noEmit
    step 'server + shared + scripts tests' bun run test
    step 'ui tests (Angular CLI on Node)' bun run --cwd ui test
    step 'dependency budget + npm licences' bun run check-deps
    step 'third-party notices' bun run check-third-party
    step 'bun audit (high)' bun audit --audit-level=high
    step 'production build' bun run build
}

sources() {
    local evidence="$CI_OUT/source-archive.txt" manifest
    rm -f -- "$CI_OUT/source-release.json"
    step 'fetch corresponding sources' bun scripts/source-archive.ts fetch 2>&1 | tee "$evidence"
    step 'verify source archive' bun scripts/source-archive.ts verify 2>&1 | tee -a "$evidence"
    manifest=$(sed -n 's/^Release manifest: //p' "$evidence")
    if [[ -n $manifest ]]; then
        cp -- "$manifest" "$CI_OUT/source-release.json"
    fi
}

image_gate() {
    # shellcheck source=image/versions.env
    source image/versions.env
    if [[ ! -e node_modules/@npc/shared/package.json ]]; then
        step 'frozen install (acceptance helpers import the workspace)' bun install --frozen-lockfile
    fi
    if [[ ${SKIP_BUILD:-0} != 1 ]]; then
        step 'compose build (amd64, local cache)' docker compose -f compose.yaml -f compose.dev.yaml build
    fi
    if [[ ${CI_KEEP_DATA:-0} != 1 && -d data && -n "$(ls -A data 2>/dev/null)" ]]; then
        docker compose -f compose.yaml -f compose.dev.yaml down > /dev/null 2>&1 || true
        rm -rf "$CI_OUT/data.previous"
        mv data "$CI_OUT/data.previous"
    fi
    mkdir -p data
    step 'image acceptance on dev ports' env SKIP_BUILD=1 LOG_DIR="$CI_OUT/acceptance" bash image/scripts/acceptance.sh
    step 'third-party notices' bun run check-third-party
    step 'syft: image catalog' syft_image
    step 'syft: bun.lock catalog' syft_lockfile
    step 'merge SBOM with the source-built inventory' python3 scripts/complete-sbom.py \
        "$CI_OUT/image.syft.cdx.json" "$CI_OUT/npm.syft.cdx.json" "$CI_OUT/sbom.cdx.json"
    cp image/inventory.json "$CI_OUT/inventory.json"
}

started=$SECONDS
case ${1:-all} in
    checks) checks ;;
    sources) sources ;;
    image) image_gate ;;
    all) checks; sources; image_gate ;;
    *) echo 'usage: scripts/ci.sh [checks|sources|image|all]' >&2; exit 2 ;;
esac
printf '\nCI passed (%s) in %ds. Evidence: %s\n' "${1:-all}" $((SECONDS - started)) "$CI_OUT"
