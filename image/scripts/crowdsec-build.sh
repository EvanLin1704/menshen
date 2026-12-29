#!/usr/bin/env bash
set -euo pipefail
source /build/image/versions.env
export GOOS=linux GOARCH=$TARGETARCH GOMAXPROCS=${BUILD_JOBS:-4}
case "$TARGETARCH" in
    amd64)
        [[ $BUILDARCH == amd64 ]] || { echo 'amd64 cgo requires an amd64 builder' >&2; exit 1; }
        export CGO_ENABLED=1
        sqlite=mattn
        ;;
    arm64) export CGO_ENABLED=0; sqlite=modernc ;;
    *) echo "Unsupported CrowdSec architecture: $TARGETARCH" >&2; exit 1 ;;
esac
make BUILD_STATIC=1 BUILD_SQLITE="$sqlite" BUILD_RE2_WASM=1 \
    BUILD_VERSION="$CROWDSEC_VERSION" BUILD_TAG="$CROWDSEC_BUILD_TAG" \
    BUILD_TIMESTAMP="$CROWDSEC_BUILD_TIMESTAMP" build-info crowdsec cscli
mkdir -p /out/usr/local/bin /out/etc/npc /out/usr/share/licenses/CROWDSEC
install -m755 cmd/crowdsec/crowdsec cmd/crowdsec-cli/cscli /out/usr/local/bin/
for binary in crowdsec cscli; do
    readelf -l "/out/usr/local/bin/$binary" > "/out/etc/npc/$binary-linkage.txt"
    ! grep -q INTERP "/out/etc/npc/$binary-linkage.txt"
    file "/out/usr/local/bin/$binary"
    wc -c "/out/usr/local/bin/$binary"
    if [[ $TARGETARCH == "$BUILDARCH" ]]; then
        if [[ $binary == cscli ]]; then arg=version; else arg=-version; fi
        "/out/usr/local/bin/$binary" "$arg"
    fi
done
printf 'source=%s\ngo=%s\narch=%s\nsqlite=%s\nre2=wasm\ncgo=%s\n' \
    "$CROWDSEC_SRC_SHA256" "$(go version)" "$TARGETARCH" "$sqlite" "$CGO_ENABLED" > /out/etc/npc/crowdsec-build.txt
install -m644 LICENSE /out/usr/share/licenses/CROWDSEC/
