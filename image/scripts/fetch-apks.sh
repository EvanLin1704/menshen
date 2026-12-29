#!/bin/sh
set -eu
set -a
. /build/image/versions.env
set +a
mkdir -p /downloads/apk
case "${APK_ARCH:-${TARGETARCH:-}}" in
    amd64) ids=$BUILD_APKS; prefix=APK ;;
    arm64) ids=$BUILD_APKS_ARM64; prefix=APK_ARM64 ;;
    *) echo "Unsupported APK architecture" >&2; exit 1 ;;
esac
for id in $ids; do
    url=$(printenv "${prefix}_${id}_URL")
    hash=$(printenv "${prefix}_${id}_SHA256")
    archive=/downloads/apk/${url##*/}
    wget -q -O "$archive" "$url"
    printf '%s  %s\n' "$hash" "$archive" | sha256sum -c -
done
