#!/usr/bin/env bash
set -euo pipefail
source /build/image/versions.env
mkdir -p /sources /downloads
for component in ${FETCH_COMPONENTS:-$COMPONENTS}; do
    case "$component" in
        BUN*|GO|CROWDSEC_HUB|OPENSSL_CLI) continue ;;
        CROWDSEC) [[ ${FETCH_COMPONENTS:-} == CROWDSEC ]] || continue ;;
        LEGO_*|TINI_*) [[ "$component" == *"${TARGETARCH^^}" ]] || continue ;;
    esac
    url_key=${component}_URL
    hash_key=${component}_SHA256
    if [[ $component == CROWDSEC ]]; then
        url_key=CROWDSEC_SRC_URL
        hash_key=CROWDSEC_SRC_SHA256
    fi
    archive=/downloads/$component
    curl --fail --location --retry 3 --proto '=https' --tlsv1.2 "${!url_key}" -o "$archive"
    printf '%s  %s\n' "${!hash_key}" "$archive" | sha256sum -c -
    if [[ "$component" != TINI_* ]]; then
        mkdir -p "/sources/$component"
        case "$component" in
            LEGO_*) tar -xf "$archive" -C "/sources/$component" ;;
            *) tar -xf "$archive" -C "/sources/$component" --strip-components=1 ;;
        esac
    fi
done
