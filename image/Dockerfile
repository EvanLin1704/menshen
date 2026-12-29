ARG ALPINE_IMAGE=alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
ARG BUN_IMAGE=oven/bun:1.4.5-alpine@sha256:da816670775f4c2b4e990b6b1847cf5540dcdc721a42033dd331ce7a88ba6a3b
ARG GO_IMAGE=golang:1.27.5-alpine3.24@sha256:73ccbb50bd7aee45389a12248d61e76f144a841429551fd6208201b535b09868
FROM --platform=$BUILDPLATFORM ${GO_IMAGE} AS crowdsec-source
ARG BUILDARCH
WORKDIR /build
ENV GOTOOLCHAIN=local GOFLAGS=-mod=readonly
COPY image/versions.env image/versions.env
COPY image/scripts/fetch-apks.sh image/scripts/fetch.sh image/scripts/
RUN APK_ARCH="$BUILDARCH" sh image/scripts/fetch-apks.sh && \
    apk add --no-cache --no-network /downloads/apk/*.apk
RUN FETCH_COMPONENTS=CROWDSEC bash image/scripts/fetch.sh
WORKDIR /sources/CROWDSEC
COPY image/crowdsec/ /build/image/crowdsec/
RUN . /build/image/versions.env && \
    echo "$CROWDSEC_GOMOD_SHA256  /build/image/crowdsec/go.mod" | sha256sum -c - && \
    echo "$CROWDSEC_GOSUM_SHA256  /build/image/crowdsec/go.sum" | sha256sum -c - && \
    cp /build/image/crowdsec/go.mod /build/image/crowdsec/go.sum .
RUN --mount=type=cache,target=/go/pkg/mod go mod download && go mod verify
COPY image/scripts/crowdsec-build.sh /build/image/scripts/

FROM crowdsec-source AS crowdsec-licenses
COPY image/scripts/crowdsec-licenses.py /build/image/scripts/
COPY image/crowdsec-licenses.sum /build/image/
RUN --mount=type=cache,target=/go/pkg/mod \
    . /build/image/versions.env && \
    echo "$CROWDSEC_LICENCE_SUM_SHA256  /build/image/crowdsec-licenses.sum" | sha256sum -c - && \
    python3 /build/image/scripts/crowdsec-licenses.py --prepare && \
    go mod download all && go mod verify && \
    cmp go.sum /tmp/crowdsec-licenses.go.sum && \
    python3 /build/image/scripts/crowdsec-licenses.py

FROM crowdsec-licenses AS crowdsec-licenses-checked
COPY image/THIRD_PARTY-crowdsec.md /tmp/THIRD_PARTY-crowdsec.md
RUN cmp /licenses/THIRD_PARTY-crowdsec.md /tmp/THIRD_PARTY-crowdsec.md

FROM crowdsec-source AS crowdsec-build
ARG TARGETARCH
ARG BUILDARCH
ARG BUILD_JOBS=4
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    bash /build/image/scripts/crowdsec-build.sh

FROM crowdsec-build AS crowdsec-modules-checked
ARG TARGETARCH
COPY image/scripts/crowdsec-modules.py /build/image/scripts/
COPY server/src/intel/crowdsec-modules*.json /tmp/
RUN . /build/image/versions.env && \
    case "$TARGETARCH" in \
        amd64) inventory=/tmp/crowdsec-modules.json ;; \
        arm64) inventory=/tmp/crowdsec-modules-arm64.json ;; \
        *) exit 1 ;; \
    esac && \
    python3 /build/image/scripts/crowdsec-modules.py --component-version "$CROWDSEC_VERSION" \
        /out/usr/local/bin/crowdsec /out/usr/local/bin/cscli > /tmp/crowdsec-modules-built.json && \
    cmp /tmp/crowdsec-modules-built.json "$inventory"

FROM crowdsec-source AS crowdsec-seed
ARG BUILDARCH
ARG BUILD_JOBS=4
RUN --mount=type=cache,target=/go/pkg/mod \
    --mount=type=cache,target=/root/.cache/go-build \
    TARGETARCH="$BUILDARCH" bash /build/image/scripts/crowdsec-build.sh
COPY image/scripts/crowdsec-seed.sh image/scripts/crowdsec-hub.py /build/image/scripts/
RUN bash /build/image/scripts/crowdsec-seed.sh fetch
RUN --network=none bash /build/image/scripts/crowdsec-seed.sh install

FROM ${ALPINE_IMAGE} AS build
ARG TARGETARCH
ARG BUILD_JOBS=4
WORKDIR /build
COPY image/versions.env image/versions.env
COPY image/scripts/fetch-apks.sh image/scripts/fetch-apks.sh
RUN sh image/scripts/fetch-apks.sh && \
    apk add --no-cache --no-network /downloads/apk/*.apk
COPY image/scripts/fetch.sh image/scripts/fetch.sh
RUN bash image/scripts/fetch.sh
COPY image/scripts/build.sh image/scripts/inventory.py image/scripts/tini.py image/scripts/
COPY image/rootfs/etc/nginx/ image/rootfs/etc/nginx/
COPY image/rootfs/usr/ image/rootfs/usr/
RUN bash image/scripts/build.sh
RUN cd /sources/OPENSSL && \
    rm -f apps/openssl && \
    make -j"$BUILD_JOBS" apps/openssl LDFLAGS=-static && \
    install -m755 apps/openssl /out/usr/local/bin/openssl && \
    strip /out/usr/local/bin/openssl && \
    ! readelf -l /out/usr/local/bin/openssl | grep -q INTERP

FROM --platform=$BUILDPLATFORM ${BUN_IMAGE} AS npc-build
ARG TARGETARCH
WORKDIR /build
COPY package.json bun.lock bunfig.toml ./
COPY server/ server/
COPY shared/ shared/
COPY ui/ ui/
COPY image/versions.env image/versions.env
RUN bun install --frozen-lockfile --ignore-scripts
COPY scripts/npm-inventory.ts scripts/
RUN --network=none mkdir -p /out && bun run scripts/npm-inventory.ts /out/npm-inventory.json /out/npm-licenses
COPY tsconfig.base.json ./
RUN bun run --cwd ui build && chmod -R a+rX ui/dist/npc-ui/browser
COPY image/versions.env /tmp/versions.env
RUN . /tmp/versions.env && \
    case "$TARGETARCH" in \
      amd64) bun_arch=x64; bun_target=x64; compile_script=compile ;; \
      arm64) bun_arch=aarch64; bun_target=arm64; compile_script=compile:arm64; \
             BUN_MUSL_URL=$BUN_MUSL_ARM64_URL; BUN_MUSL_SHA256=$BUN_MUSL_ARM64_SHA256 ;; \
      *) exit 1 ;; \
    esac && \
    wget -q "$BUN_MUSL_URL" -O /tmp/bun-musl.zip && \
    echo "$BUN_MUSL_SHA256  /tmp/bun-musl.zip" | sha256sum -c - && \
    unzip -q /tmp/bun-musl.zip -d /tmp/bun-musl && \
    cd server && bun run "$compile_script" --compile-executable-path=/tmp/bun-musl/bun-linux-$bun_arch-musl/bun && \
    mkdir -p /out && cp out/npc /out/npc && \
    bun build --compile --target=bun-linux-$bun_target-musl --minify \
        --compile-executable-path=/tmp/bun-musl/bun-linux-$bun_arch-musl/bun \
        src/probes/runtime.ts --outfile /out/runtime-probe

FROM build AS suricata-build
ARG TARGETARCH
COPY image/scripts/suricata-build.py image/scripts/ips-launcher.c /build/image/scripts/
COPY image/suricata-licenses.json /build/image/
COPY image/licenses/suricata/ /build/image/licenses/suricata/
COPY image/rootfs/etc/npc/suricata/ /build/image/rootfs/etc/npc/suricata/
RUN test "$TARGETARCH" = amd64 && python3 image/scripts/suricata-build.py && \
    mkdir -p /ips-out/usr/local/bin && \
    cc -std=c11 -Os -Wall -Wextra -Werror -static -s \
        image/scripts/ips-launcher.c -o /ips-out/usr/local/bin/npc-ips

FROM build AS runtime-licenses
COPY image/scripts/licence-notices.py /build/image/scripts/
COPY image/runtime-licenses.json /build/image/
COPY image/licenses/runtime/ /build/image/licenses/runtime/
RUN --network=none python3 image/scripts/licence-notices.py install-runtime /runtime-licenses

FROM ${ALPINE_IMAGE} AS runtime
COPY image/versions.env /tmp/versions.env
RUN --mount=type=bind,from=build,source=/downloads/apk,target=/packages \
    --mount=type=bind,from=build,source=/bin/busybox,target=/tmp/busybox \
    --mount=type=bind,from=suricata-build,source=/ips-installed,target=/tmp/ips-installed \
    . /tmp/versions.env && \
    apk add --no-cache --no-network \
        "/packages/musl-$MUSL_VERSION.apk" \
        "/packages/libgcc-$LIBGCC_VERSION.apk" \
        "/packages/libstdc++-$LIBSTDCXX_VERSION.apk" && \
    rm /tmp/versions.env && \
    apk del --no-cache --no-network alpine-baselayout alpine-baselayout-data alpine-keys \
        alpine-release apk-tools busybox busybox-binsh musl-utils scanelf ssl_client && \
    /tmp/busybox rm -rf /bin /sbin /usr/bin /usr/sbin && \
    /tmp/busybox cat /tmp/ips-installed >> /lib/apk/db/installed
COPY --from=build /out/ /
COPY --from=suricata-build /ips-out/ /
COPY --from=crowdsec-modules-checked /out/ /
COPY --from=crowdsec-seed /data/crowdsec/ /usr/share/npc/crowdsec/seed/
COPY --from=crowdsec-seed /seed-licenses/ /usr/share/licenses/crowdsec-hub/
COPY image/THIRD_PARTY.md image/THIRD_PARTY-crowdsec.md image/SOURCE-OFFER.md /usr/share/licenses/
COPY LICENSE /usr/share/licenses/menshen/LICENSE
COPY --from=crowdsec-licenses-checked /licenses/notices/ /usr/share/licenses/crowdsec-go/
COPY --from=runtime-licenses /runtime-licenses/ /usr/share/licenses/runtime/
COPY --from=npc-build /out/npc /usr/local/bin/npc
COPY --from=npc-build /out/npm-inventory.json /etc/npc/npm-inventory.json
COPY --from=npc-build /out/npm-licenses/ /usr/share/licenses/npm/
COPY --from=npc-build /build/ui/dist/npc-ui/3rdpartylicenses.txt /usr/share/licenses/ui/3rdpartylicenses.txt
COPY --from=npc-build --chown=0:0 /build/ui/dist/npc-ui/browser/ /usr/share/npc/admin/
COPY --from=build /etc/os-release /etc/alpine-release /etc/
RUN --mount=type=bind,from=build,source=/bin/busybox,target=/tmp/busybox \
    ["/tmp/busybox", "sh", "-ec", "for p in /bin/sh /bin/ash /bin/bash /bin/busybox /usr/bin/python* /usr/local/bin/python* /usr/lib/python* /sbin/apk; do test ! -e \"$p\"; done; /usr/bin/suricata --build-info"]
USER 65532:65532
ENV TZ=Asia/Taipei
EXPOSE 80 443/tcp 443/udp 81
ENTRYPOINT ["/sbin/tini","--"]
CMD ["/usr/local/bin/npc"]
