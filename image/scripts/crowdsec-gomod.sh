#!/bin/sh
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/../.." && pwd)
. "$root/image/versions.env"
exec docker run --rm --user "$(id -u):$(id -g)" \
    -e HOME=/tmp -e GOTOOLCHAIN=local -e GOFLAGS=-mod=readonly \
    -v "$root:/work" -w /work "$GO_IMAGE" sh -ec '
    . /work/image/versions.env
    work=$(mktemp -d)
    trap '\''rm -rf "$work"'\'' EXIT
    wget -q "$CROWDSEC_SRC_URL" -O "$work/source.tar.gz"
    echo "$CROWDSEC_SRC_SHA256  $work/source.tar.gz" | sha256sum -c -
    mkdir "$work/source"
    tar -xf "$work/source.tar.gz" -C "$work/source" --strip-components=1
    cd "$work/source"
    set --
    for override in $CROWDSEC_MODULE_OVERRIDES; do
        required=${override%%=*}
        if [ "$required" != "$override" ]; then
            go mod edit "-replace=${required%@*}=${override#*=}"
        fi
        set -- "$@" "$required"
    done
    go get "$@"
    go mod download
    go mod verify
    mkdir -p /work/image/crowdsec
    cp go.mod go.sum /work/image/crowdsec/
    sha256sum /work/image/crowdsec/go.mod /work/image/crowdsec/go.sum
    '
