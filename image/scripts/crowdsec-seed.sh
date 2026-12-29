#!/usr/bin/env bash
set -euo pipefail
source /build/image/versions.env
cscli=/out/usr/local/bin/cscli
config=/tmp/crowdsec-seed.yaml
case "${1:-}" in
fetch)
    mkdir -p /data/crowdsec/{data,hub}
    cat > "$config" <<EOF
common:
  log_media: stdout
  log_level: info
config_paths:
  config_dir: /data/crowdsec
  hub_dir: /data/crowdsec/hub
  index_path: /data/crowdsec/hub/.index.json
  data_dir: /data/crowdsec/data
cscli:
  hub_branch: $CROWDSEC_HUB_COMMIT
  __hub_url_template__: https://raw.githubusercontent.com/crowdsecurity/hub/%s/%s
EOF
    "$cscli" -c "$config" hub update
    echo "$CROWDSEC_HUB_INDEX_SHA256  /data/crowdsec/hub/.index.json" | sha256sum -c -
    for id in $CROWDSEC_HUB_DATA; do
        url_key=HUB_DATA_${id}_URL; hash_key=HUB_DATA_${id}_SHA256; path_key=HUB_DATA_${id}_PATH
        path=/data/crowdsec/data/${!path_key}
        curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 "${!url_key}" -o "$path"
        echo "${!hash_key}  $path" | sha256sum -c -
    done
    mkdir -p /seed-licenses
    for name in HUB CRS; do
        url_key=${name}_LICENSE_URL; hash_key=${name}_LICENSE_SHA256
        curl --fail --silent --show-error --location --retry 3 --proto '=https' --tlsv1.2 "${!url_key}" -o "/seed-licenses/$name-LICENSE"
        echo "${!hash_key}  /seed-licenses/$name-LICENSE" | sha256sum -c -
    done
    ;;
install)
    cp -a /sources/CROWDSEC/config/patterns /data/crowdsec/patterns
    python3 /build/image/scripts/crowdsec-hub.py
    "$cscli" -c "$config" collections install \
        crowdsecurity/nginx crowdsecurity/base-http-scenarios crowdsecurity/http-cve \
        crowdsecurity/appsec-virtual-patching crowdsecurity/appsec-generic-rules crowdsecurity/appsec-crs crowdsecurity/suricata
    "$cscli" -c "$config" parsers install crowdsecurity/syslog-logs crowdsecurity/dateparse-enrich crowdsecurity/whitelists
    "$cscli" -c "$config" parsers list -o json > /tmp/seed-parsers.json
    for id in $CROWDSEC_HUB_DATA; do
        hash_key=HUB_DATA_${id}_SHA256; path_key=HUB_DATA_${id}_PATH
        echo "${!hash_key}  /data/crowdsec/data/${!path_key}" | sha256sum -c -
    done
    "$cscli" -c "$config" collections list -o json > /tmp/seed-collections.json
    find /data/crowdsec -type d -exec chmod 755 '{}' +
    find /data/crowdsec -type f -exec chmod 644 '{}' +
    chown -R 0:0 /data/crowdsec
    ;;
*) echo 'usage: crowdsec-seed.sh fetch|install' >&2; exit 1 ;;
esac
