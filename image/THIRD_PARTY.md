# Third-party image components

Updated 2026-12-21. `versions.env` is the version/checksum source of truth;
`inventory.json` is generated. Source archive hashes are rechecked during every
uncached build. Licence texts ship under `/usr/share/licenses`: source-built components by name,
`menshen/` for Menshen itself (AGPL-3.0-only), `runtime/` for the fetched binaries and runtime libraries, `npm/` and `ui/` for the code compiled into npc and
the admin UI, `crowdsec-go/`, `crowdsec-hub/` and `suricata/` (sections below).

The GPL and LGPL components (Suricata and the GPL/LGPL libraries it loads, the GCC runtime libraries, and
JavaScriptCore and tinycc inside `npc`) come with the written source offer in `SOURCE-OFFER.md`;
`source-offer.json` pins every source file.

| Component | Version | Licence | Source |
| --- | --- | --- | --- |
| nginx | 1.30.9 | BSD-2-Clause | [upstream artifact](https://nginx.org/download/nginx-1.30.9.tar.gz) |
| openssl | 3.5.10 | Apache-2.0 | [upstream artifact](https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz) |
| openssl-cli | 3.5.10 | Apache-2.0 | Built statically from the same verified OpenSSL source above |
| bun | 1.4.5 | MIT | [source and bundled notices](https://github.com/oven-sh/bun/tree/bun-v1.4.5) |
| bun-musl | 1.4.5 | MIT | [compiled runtime artifact](https://github.com/oven-sh/bun/releases/download/bun-v1.4.5/bun-linux-x64-musl.zip) |
| pcre2 | pcre2-10.50 | BSD-3-Clause | [upstream artifact](https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.50/pcre2-10.50.tar.gz) |
| zlib | v1.4 | Zlib | [upstream artifact](https://github.com/madler/zlib/releases/download/v1.4/zlib-1.4.tar.gz) |
| maxminddb | 1.14.1 | Apache-2.0 | [upstream artifact](https://github.com/maxmind/libmaxminddb/releases/download/1.14.1/libmaxminddb-1.14.1.tar.gz) |
| zstd | v1.6.0 | BSD-3-Clause | [upstream artifact](https://github.com/meta/zstd/releases/download/v1.6.0/zstd-1.6.0.tar.gz) |
| luajit | v2.1-20261117 | MIT | [upstream artifact](https://codeload.github.com/openresty/luajit2/tar.gz/v2.1-20261117) |
| lua-nginx | v0.10.32rc8 | BSD-2-Clause | [upstream artifact](https://codeload.github.com/openresty/lua-nginx-module/tar.gz/v0.10.32rc8) |
| resty-core | v0.1.35rc3 | BSD-2-Clause | [upstream artifact](https://codeload.github.com/openresty/lua-resty-core/tar.gz/v0.1.35rc3) |
| resty-lrucache | v0.15 | BSD-2-Clause | [upstream artifact](https://codeload.github.com/openresty/lua-resty-lrucache/tar.gz/v0.15) |
| ndk | v0.3.4 | BSD-3-Clause | [upstream artifact](https://codeload.github.com/vision5/ngx_devel_kit/tar.gz/v0.3.4) |
| ngx-brotli | 53e0fb55f250f48fe80c0ddbf6c0f7103cdbaae1 | BSD-2-Clause | [upstream artifact](https://codeload.github.com/google/ngx_brotli/tar.gz/53e0fb55f250f48fe80c0ddbf6c0f7103cdbaae1) |
| brotli | db24a98aed38a16de78cc05ca15cdd8dc2a0d92d | MIT | [upstream artifact](https://codeload.github.com/google/brotli/tar.gz/db24a98aed38a16de78cc05ca15cdd8dc2a0d92d) |
| ngx-zstd | 0.1.1 | BSD-2-Clause | [upstream artifact](https://codeload.github.com/tokers/zstd-nginx-module/tar.gz/0.1.1) |
| headers-more | v0.42 | BSD-2-Clause | [upstream artifact](https://codeload.github.com/openresty/headers-more-nginx-module/tar.gz/v0.42) |
| geoip2 | 3.4 | BSD-2-Clause | [upstream artifact](https://codeload.github.com/leev/ngx_http_geoip2_module/tar.gz/3.4) |
| crowdsec | v1.8.3 | MIT | [v1.8.3 source](https://github.com/crowdsecurity/crowdsec/archive/refs/tags/v1.8.3.tar.gz), Go module overrides (klauspost/compress 1.20.2, x/net 0.64.0) — approved 2026-11-20, extended to v1.8.3 on 2026-12-16; Go 1.27.5, static musl on amd64, pure Go on arm64 |
| bouncer | v1.2.6 | MIT | [upstream artifact](https://github.com/crowdsecurity/cs-nginx-bouncer/releases/download/v1.2.6/crowdsec-nginx-bouncer.tgz) |
| lego-amd64 | v5.10.3 | MIT | [upstream artifact](https://github.com/go-acme/lego/releases/download/v5.10.3/lego_v5.10.3_linux_amd64.tar.gz) |
| tini-amd64 | v0.19.0 | MIT | [Alpine APK](https://dl-cdn.alpinelinux.org/alpine/v3.24/community/x86_64/tini-static-0.19.0-r3.apk) |
| lego-arm64 | v5.10.3 | MIT | [upstream artifact](https://github.com/go-acme/lego/releases/download/v5.10.3/lego_v5.10.3_linux_arm64.tar.gz) |
| tini-arm64 | v0.19.0 | MIT | [Alpine APK](https://dl-cdn.alpinelinux.org/alpine/v3.24/community/aarch64/tini-static-0.19.0-r3.apk) |
| lua-cjson | 2.1.0.20 | MIT | [upstream artifact](https://codeload.github.com/openresty/lua-cjson/tar.gz/2.1.0.20) |
| resty-http | v0.18.0 | BSD-2-Clause | [upstream artifact](https://codeload.github.com/ledgetech/lua-resty-http/tar.gz/v0.18.0) |
| resty-string | v0.19 | BSD-2-Clause | [upstream artifact](https://codeload.github.com/openresty/lua-resty-string/tar.gz/v0.19) |
| musl | 1.2.6-r3 | MIT | [upstream artifact](https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/musl-1.2.6-r3.apk) |
| libgcc | 15.2.0-r5 | GPL-3.0-or-later WITH GCC-exception-3.1 | [upstream artifact](https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/libgcc-15.2.0-r5.apk) |
| libstdcxx | 15.2.0-r5 | GPL-3.0-or-later WITH GCC-exception-3.1 | [upstream artifact](https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/libstdc++-15.2.0-r5.apk) |
| ca-certificates | 20261020-r0 | MPL-2.0 (trust data) | [upstream artifact](https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/ca-certificates-bundle-20261020-r0.apk) |
| tzdata | 2026f-r0 | Public-Domain | [upstream artifact](https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/tzdata-2026f-r0.apk) |

| go | 1.27.5 | BSD-3-Clause | [Official Go toolchain](https://github.com/golang/go/tree/go1.27.5); digest-pinned builder only |
| crowdsec-hub | 2026-10-30 | MIT | [Hub snapshot](https://github.com/crowdsecurity/hub/tree/61d1bc837ff339d83deff6bb0380ce4f4bba5cfa); includes separately attributed Apache-2.0 OWASP CRS data |
| bun-musl-arm64 | 1.4.5 | MIT | [arm64 compiled runtime](https://github.com/oven-sh/bun/releases/download/bun-v1.4.5/bun-linux-aarch64-musl.zip) |

Build tools remain in the build stage; all 132 APK archive hashes (66 per architecture) are recorded
in versions.env, and their installed versions in `/etc/npc/build-packages.txt`.

## Runtime platform and transitive licensing

| Component | Version | Licence / status | Source |
| --- | --- | --- | --- |
| Alpine build / runtime base | 3.24.4 (digest in versions.env) | Distribution; final filesystem removes BusyBox, apk and their dependencies | https://alpinelinux.org/ |
| musl | 1.2.6-r3 | MIT | https://musl.libc.org/; text in `runtime/musl/` |
| libgcc, libstdc++ | 15.2.0-r5 | GPL-3.0-or-later WITH GCC-exception-3.1; needed by compiled Bun, outside the literal permissive-only list | https://gcc.gnu.org/onlinedocs/libstdc++/manual/license.html; texts in `runtime/gcc/` |
| CA trust bundle | Alpine ca-certificates 20261020-r0 | Mozilla trust data (MPL-2.0); not application code | https://curl.se/docs/caextract.html; text in `runtime/ca-certificates/` |
| tzdata | 2026f-r0 | Public domain timezone data | https://www.iana.org/time-zones |

The names and licences above describe upstream projects, **not a claim that all
transitive code in their binaries is permissively licensed**. In particular:

- CrowdSec and cscli are now compiled here from v1.8.3 with Go 1.27.5. amd64
  links mattn SQLite against musl; arm64 uses modernc SQLite without cgo. Both
  use the upstream WASM RE2 backend because Alpine 3.24 does not provide the
  static RE2/Abseil libraries. Neither CrowdSec binary links glibc.
- [The complete CrowdSec module licence list](THIRD_PARTY-crowdsec.md) records
  all 455 modules, their exact versions and SHA-256 of each examined notice.
  Original notices are shipped under `/usr/share/licenses/crowdsec-go/`.
  This graph includes build/test modules and alternate backends; Syft also
  records the actual modules linked into each binary.
- The graph contains MPL-2.0 modules (go-sql-driver/mysql, HashiCorp go-plugin,
  go-version, golang-lru/v2, hcl/v2 and yamux, r3labs/diff/v2, pgregory.net/rapid).
  These unmodified modules are covered by the project owner's source-build approval of
  2026-10-30 and its module-override extension of 2026-11-20.
  go-digest additionally includes
  a CC-BY-SA-4.0 notice for its documentation, not its Apache-2.0 Go code.
- The unmodified lego release still embeds MPL-2.0 dependencies, including
  [go-retryablehttp](https://github.com/hashicorp/go-retryablehttp/blob/v0.7.8/LICENSE),
  covered by the existing upstream-binary review. lego's own LICENSE is in `LEGO_AMD64/`;
  upstream ships no separate notices for the Go modules inside the binary.
- `/sbin/tini` is Alpine's `tini-static` 0.19.0-r3: upstream [tini v0.19.0](https://github.com/krallin/tini/tree/v0.19.0)
  built statically against musl ([Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/494a61016db8d643534788c47f074935ef2e6035/community/tini/APKBUILD)). tini's MIT licence is in
  `runtime/tini/`, musl's in `runtime/musl/`.
- The permissive-only policy covers npc's own dependencies. The upstream binaries and
  runtime libraries above contain the copyleft parts named in this file, redistributed
  unmodified under the approved classes; the release gate's CycloneDX SBOM lists the
  modules actually linked into each binary.

`ngx_brotli` itself is BSD-2-Clause (its upstream LICENSE), while its Brotli
submodule is MIT.
The bouncer (v1.2.6) bundles the crowdsec Lua library (MIT); lua-cjson and
lua-resty-http / lua-resty-string are its necessary transitive runtime dependencies, not new npm
control-plane dependencies. The bouncer runs in nginx's access phase.

The Bun builder is `oven/bun:1.4.5-alpine`, pinned by OCI index digest in
versions.env. Its musl runtime is separately pinned by ZIP SHA-256 and embedded
in `/usr/local/bin/npc`; the builder image is not shipped. Bun (MIT) statically
links JavaScriptCore/WebKit (LGPL-2 and LGPL-2.1, parts under Apple's BSD licence) and
tinycc (LGPL-2.1) into `npc`. Bun's `LICENSE.md`, which names every library Bun links
and its licence, is in `runtime/bun/`; the LGPL and Apple texts are in `runtime/bun-webkit/`
and `runtime/bun-tinycc/`. The sources are Bun's tag `bun-v1.4.5`
(https://github.com/oven-sh/bun/tree/bun-v1.4.5), the WebKit fork commit it pins
(https://github.com/oven-sh/WebKit/tree/d6375c72affe0f70222cdcb45012b10f0bf3a9d5) and
its tinycc fork commit
(https://github.com/oven-sh/tinycc/tree/05f0fafaa3be31e31d7b4b5c17dc60f62c991171).
The other libraries Bun links (BoringSSL, mimalloc, zlib-ng and the rest of Bun's list)
carry permissive licences; their texts are not shipped separately, as in Bun's own
release. OpenSSL's source
license notice is retained under `/usr/share/licenses/OPENSSL`; the CLI adds no
new source component or runtime library dependency. Bootstrap private keys are
created only on the persistent data mount at runtime.

## Code compiled into npc and the admin UI

`npc` is a `bun build --compile` executable: npc's own code, the npm packages the
control plane uses and the Bun runtime. The licence files of every npm package in
that closure (the list in `/etc/npc/npm-inventory.json`) are copied from the frozen
installation at build time to `npm/<name>@<version>/`; the build fails when a package
has none. The admin UI's bundled packages are listed with their licence texts in
`ui/3rdpartylicenses.txt` (Angular's build output). The icon sprite and the world map
carry their own notices next to them in the admin UI's `assets/` (Lucide ISC, Natural
Earth public domain).

Runtime texts in `runtime/` are vendored under `image/licenses/runtime/` with their
source URLs and SHA-256 in `image/runtime-licenses.json`, checked by
`bun run check-third-party` and again during the image build.

## Offline hub seed

The seven collections and their dependency closure are installed at image build
from hub commit `61d1bc837ff339d83deff6bb0380ce4f4bba5cfa`. The index and all 61
supplemental files have SHA-256 pins in versions.env. Hub YAML is authenticated
by the index's embedded SHA-256 digests. The bundled OWASP CRS rule/data files
carry Apache-2.0 notices (some retain upstream 4.0.0-rc1 headers); their exact
bytes, not an inferred common CRS release, are pinned. Original hub MIT and CRS
Apache-2.0 licence texts are under `/usr/share/licenses/crowdsec-hub/`.
The ban/captcha HTML templates are authored by npc; the captcha template preserves
the three substitution placeholders used by the bouncer. No upstream template markup is copied.
No config, credentials or notification plugins are
created in the seed; runtime configuration belongs to T2.2.

## Suricata and its Alpine runtime closure (I1)

The project owner approved Suricata (GPL-2.0-only) and its unmodified Alpine runtime libraries
on 2026-11-11. Suricata runs as a separate process; nothing links it into npc.
Only the package binary and its resolved shared libraries are copied. Python helpers,
package scripts, and bundled rules are excluded. ET Open is downloaded on the user’s
machine by I2 and is never redistributed. Alpine package licence expressions below
cover the entire upstream package (including tools we do not ship). Original licence
texts are in `image/licenses/suricata/`, installed at `/usr/share/licenses/suricata/`,
and authenticated by `image/suricata-licenses.json`. The unmodified source archives
and exact Alpine build recipes (including patches) are linked for each package.
Suricata’s source includes its Rust dependency sources and their notices.
The already shipped musl and GCC runtime libraries retain the existing approval.

| Component | Version | Licence | Source |
| --- | --- | --- | --- |
| suri-hiredis | 1.3.0-r0 | BSD-3-Clause | [source](https://github.com/redis/hiredis/archive/v1.3.0.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/661cc29e567f1cc39fe4c39717f313f41d4774cc/main/hiredis/APKBUILD); [licence texts](licenses/suricata/hiredis/) |
| suri-jansson | 2.15.0-r0 | MIT | [source](https://github.com/akheron/jansson/releases/download/v2.15.0/jansson-2.15.0.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/88919740865a31680e7f1c4cb568dfd7a87e9f08/main/jansson/APKBUILD); [licence texts](licenses/suricata/jansson/) |
| suri-libbpf | 1.7.0-r1 | LGPL-2.1-only OR BSD-2-Clause | [source](https://github.com/libbpf/libbpf/archive/v1.7.0/libbpf-1.7.0.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/4e52d88ee66dfb8d4fa39818b4dc9c3325bbfe06/main/libbpf/APKBUILD); [licence texts](licenses/suricata/libbpf/) |
| suri-libcap-ng | 0.8.5-r2 | GPL-2.0-or-later AND LGPL-2.1-or-later | [source](https://people.redhat.com/sgrubb/libcap-ng/libcap-ng-0.8.5.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/5218322ff9abeee315a9a19f9be7a1440f89d042/main/libcap-ng/APKBUILD); [licence texts](licenses/suricata/libcap-ng/) |
| suri-libelf | 0.195-r0 | GPL-3.0-or-later AND ( GPL-2.0-or-later OR LGPL-3.0-or-later ) | [source](https://sourceware.org/elfutils/ftp/0.195/elfutils-0.195.tar.bz2); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/8f13294206888f3dd44ed74a8eb3dd9934499e81/main/elfutils/APKBUILD); [licence texts](licenses/suricata/libelf/) |
| suri-libmagic | 5.47-r2 | BSD-2-Clause | [source](https://astron.com/pub/file/file-5.47.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/a05d36fa86411cd0ce86d756f818e525d0eee1c3/main/file/APKBUILD); [licence texts](licenses/suricata/libmagic/) |
| suri-libmaxminddb-libs | 1.13.3-r0 | Apache-2.0 | [source](https://github.com/maxmind/libmaxminddb/releases/download/1.13.3/libmaxminddb-1.13.3.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/08a54817abfdc81f83ae2cac4c37057632fbfab7/main/libmaxminddb/APKBUILD); [licence texts](licenses/suricata/libmaxminddb-libs/) |
| suri-libmnl | 1.0.5-r2 | LGPL-2.1-or-later | [source](https://www.netfilter.org/projects/libmnl/files/libmnl-1.0.5.tar.bz2); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/fc95c59998285564fbcb0bfb2443898c62e10171/main/libmnl/APKBUILD); [licence texts](licenses/suricata/libmnl/) |
| suri-libnet | 1.3-r0 | BSD-2-Clause | [source](https://github.com/libnet/libnet/releases/download/v1.3/libnet-1.3.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/9024026ee6838388f8b87e52a17495786ed85d4e/main/libnet/APKBUILD); [licence texts](licenses/suricata/libnet/) |
| suri-libnetfilter-log | 1.0.2-r2 | GPL-2.0-only | [source](https://www.netfilter.org/projects/libnetfilter_log/files/libnetfilter_log-1.0.2.tar.bz2); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/fc95c59998285564fbcb0bfb2443898c62e10171/main/libnetfilter_log/APKBUILD); [licence texts](licenses/suricata/libnetfilter_log/) |
| suri-libnetfilter-queue | 1.0.5-r2 | GPL-2.0-or-later | [source](https://www.netfilter.org/projects/libnetfilter_queue/files/libnetfilter_queue-1.0.5.tar.bz2); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/fc95c59998285564fbcb0bfb2443898c62e10171/main/libnetfilter_queue/APKBUILD); [licence texts](licenses/suricata/libnetfilter_queue/) |
| suri-libnfnetlink | 1.0.2-r3 | GPL-2.0-only | [source](https://www.netfilter.org/projects/libnfnetlink/files/libnfnetlink-1.0.2.tar.bz2); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/8bac74716d06c84627ab02d101fd9d2bafd0a34c/main/libnfnetlink/APKBUILD); [licence texts](licenses/suricata/libnfnetlink/) |
| suri-libpcap | 1.10.7-r0 | BSD-3-Clause | [source](https://www.tcpdump.org/release/libpcap-1.10.7.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/b58486db94a96a4f4eec23d28d4c1fbff9133b92/main/libpcap/APKBUILD); [licence texts](licenses/suricata/libpcap/) |
| suri-lz4-libs | 1.10.0-r1 | BSD-2-Clause AND GPL-2.0-or-later | [source](https://github.com/lz4/lz4/archive/v1.10.0.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/1f16962f34234a77fab0f4651459c4381b4a0cd6/main/lz4/APKBUILD); [licence texts](licenses/suricata/lz4-libs/) |
| suri-pcre2 | 10.49-r0 | BSD-3-Clause | [source](https://github.com/PCRE2Project/pcre2/releases/download/pcre2-10.49/pcre2-10.49.tar.bz2); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/3d497cbb3217749c4fb85f90f3b6f7908b0c1f95/main/pcre2/APKBUILD); [licence texts](licenses/suricata/pcre2/) |
| suricata | 8.0.8-r0 | GPL-2.0-only | [source](https://www.openinfosecfoundation.org/download/suricata-8.0.8.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/4bd1c581f2ae47bec1ca8af678bc516dda22116f/community/suricata/APKBUILD); [licence texts](licenses/suricata/suricata/) |
| suri-vectorscan | 5.4.12-r1 | BSD-3-Clause | [source](https://github.com/VectorCamp/vectorscan/archive/refs/tags/vectorscan/5.4.12.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/2a7a5bf9083f543905bd65b6b5467202ea277b8f/community/vectorscan/APKBUILD); [licence texts](licenses/suricata/vectorscan/) |
| suri-yaml | 0.2.5-r2 | MIT | [source](https://pyyaml.org/download/libyaml/yaml-0.2.5.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/8bac74716d06c84627ab02d101fd9d2bafd0a34c/main/yaml/APKBUILD); [licence texts](licenses/suricata/yaml/) |
| suri-zlib | 1.4-r0 | Zlib | [source](https://zlib.net/fossils/zlib-1.4.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/bdf501c870a92a05c097857401f69c48c4810384/main/zlib/APKBUILD); [licence texts](licenses/suricata/zlib/) |
| suri-zstd-libs | 1.6.0-r1 | BSD-3-Clause OR GPL-2.0-or-later | [source](https://github.com/facebook/zstd/archive/v1.6.0.tar.gz); [Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/8875de0237da8c118a74218f07ab60adf722e419/main/zstd/APKBUILD); [licence texts](licenses/suricata/zstd-libs/) |

Existing library sources: [libgcc](https://gcc.gnu.org/pub/gcc/releases/gcc-15.2.0/gcc-15.2.0.tar.xz) ([Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/423a8ad043d07f2c7546c8ec3e2b0384cda360ae/main/gcc/APKBUILD)); [libstdc++](https://gcc.gnu.org/pub/gcc/releases/gcc-15.2.0/gcc-15.2.0.tar.xz) ([Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/423a8ad043d07f2c7546c8ec3e2b0384cda360ae/main/gcc/APKBUILD)); [musl](https://musl.libc.org/releases/musl-1.2.6.tar.gz) ([Alpine recipe](https://raw.githubusercontent.com/alpinelinux/aports/8f79d39391b46d6dbf1800fb68b8212a21d5ee2e/main/musl/APKBUILD)).
