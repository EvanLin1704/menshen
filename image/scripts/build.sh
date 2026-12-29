#!/usr/bin/env bash
set -euo pipefail
source /build/image/versions.env
jobs=${BUILD_JOBS:-4}
export MAKEFLAGS="${MAKEFLAGS:-} --silent"
mkdir -p /opt/npc/lib /out/usr/local/sbin /out/usr/local/bin /out/sbin /out/etc/npc /out/usr/local/share/lua/5.1 /out/usr/local/lib/lua/5.1 /out/usr/share/licenses
cd /sources/LUAJIT
make -j"$jobs" PREFIX=/opt/npc BUILDMODE=static XCFLAGS='-fPIC -DLUAJIT_ENABLE_LUA52COMPAT'
make install PREFIX=/opt/npc BUILDMODE=static
cd /sources/MAXMINDDB
./configure --prefix=/opt/npc --disable-shared --enable-static --disable-tests CFLAGS='-O2 -fPIC'
make -j"$jobs"
make install
cd /sources/ZSTD
make -j"$jobs" -C lib libzstd.a CFLAGS='-O2 -fPIC'
install -m644 lib/libzstd.a /opt/npc/lib/
install -m644 lib/zstd.h lib/zstd_errors.h /opt/npc/include/
cp -a /sources/BROTLI/. /sources/NGX_BROTLI/deps/brotli/
cmake -S /sources/NGX_BROTLI/deps/brotli -B /sources/NGX_BROTLI/deps/brotli/out \
    -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DCMAKE_POSITION_INDEPENDENT_CODE=ON
cmake --build /sources/NGX_BROTLI/deps/brotli/out --parallel "$jobs"
export LUAJIT_LIB=/opt/npc/lib LUAJIT_INC=/opt/npc/include/luajit-2.1
export ZSTD_LIB=/opt/npc/lib ZSTD_INC=/opt/npc/include
export PKG_CONFIG_PATH=/opt/npc/lib/pkgconfig
cp -a /sources/RESTY_CORE/lib/. /out/usr/local/share/lua/5.1/
cp -a /sources/RESTY_LRUCACHE/lib/. /out/usr/local/share/lua/5.1/
cp -a /sources/RESTY_STRING/lib/. /out/usr/local/share/lua/5.1/
cp -a /sources/RESTY_HTTP/lib/. /out/usr/local/share/lua/5.1/
cp -a /sources/BOUNCER/lua-mod/lib/. /out/usr/local/share/lua/5.1/
mkdir -p /out/usr/share/npc/crowdsec/templates /out/usr/share/npc/crowdsec/plugins
for template in ban captcha; do
    install -m644 "/build/image/rootfs/usr/share/npc/crowdsec/templates/$template.html" /out/usr/share/npc/crowdsec/templates/
done
cp -a /opt/npc/share/luajit-*/. /out/usr/local/share/lua/5.1/
cd /sources/LUA_CJSON
make -j"$jobs" LUA_INCLUDE_DIR="$LUAJIT_INC" CFLAGS='-O2 -fPIC' LDFLAGS='-shared'
install -m755 cjson.so /out/usr/local/lib/lua/5.1/
cd /sources/NGINX
configure_nginx() {
    ./configure \
        --prefix=/etc/nginx --sbin-path=/usr/local/sbin/nginx --conf-path=/etc/nginx/nginx.conf \
        --pid-path=/run/nginx/nginx.pid --lock-path=/run/nginx/nginx.lock \
        --http-log-path=/dev/stdout --error-log-path=/dev/stderr \
        --http-client-body-temp-path=/run/nginx --http-proxy-temp-path=/run/nginx \
        --http-fastcgi-temp-path=/run/nginx --http-uwsgi-temp-path=/run/nginx --http-scgi-temp-path=/run/nginx \
        --with-http_ssl_module --with-http_v2_module --with-http_v3_module \
        --with-http_realip_module --with-http_auth_request_module --with-http_stub_status_module --with-http_gzip_static_module \
        --with-stream --with-stream_ssl_module --with-stream_ssl_preread_module --with-stream_realip_module \
        --with-threads --with-file-aio --with-pcre-jit \
        --without-http_autoindex_module --without-http_ssi_module --without-http_empty_gif_module \
        --without-http_browser_module --without-http_scgi_module --without-http_uwsgi_module \
        --without-mail_pop3_module --without-mail_imap_module --without-mail_smtp_module \
        --with-openssl=/sources/OPENSSL --with-openssl-opt='no-shared no-tests no-module no-dso' \
        --with-pcre=/sources/PCRE2 --with-zlib=/sources/ZLIB \
        --with-cc-opt='-O2 -fPIC -I/opt/npc/include' \
        --with-ld-opt="$1 -static-libgcc -L/opt/npc/lib -Wl,-E" \
        --add-module=/sources/NDK --add-module=/sources/LUA_NGINX \
        --add-module=/sources/NGX_BROTLI --add-module=/sources/NGX_ZSTD \
        --add-module=/sources/HEADERS_MORE --add-module=/sources/GEOIP2
    make -j"$jobs"
}
configure_nginx '-static'
mkdir -p /tmp/static-probe
cat > /tmp/static-probe/nginx.conf <<'EOF'
pid /tmp/static-probe/nginx.pid;
error_log stderr notice;
events {}
http {
    lua_package_path '/out/usr/local/share/lua/5.1/?.lua;/out/usr/local/share/lua/5.1/?/init.lua;;';
    init_by_lua_block { require 'resty.core'; os.exit(0) }
    client_body_temp_path /tmp/static-probe/body;
    proxy_temp_path /tmp/static-probe/proxy;
    fastcgi_temp_path /tmp/static-probe/fastcgi;
}
EOF
if objs/nginx -p /tmp/static-probe -c nginx.conf -g 'daemon off;' > /out/etc/npc/static-probe.txt 2>&1; then
    echo 'fully static nginx' >> /out/etc/npc/static-probe.txt
else
    cat /out/etc/npc/static-probe.txt
    echo 'Lua FFI requires dynamic symbol lookup; linking musl dynamically.' >> /out/etc/npc/static-probe.txt
    configure_nginx ''
    mkdir -p /out/lib
    cp -L /lib/ld-musl-*.so.1 /out/lib/
    libc=$(basename /lib/ld-musl-*.so.1)
    ln -s "$libc" /out/lib/libc.musl-"$(uname -m)".so.1
fi
install -m755 objs/nginx /out/usr/local/sbin/nginx
strip /out/usr/local/sbin/nginx
file /out/usr/local/sbin/nginx
readelf -d /out/usr/local/sbin/nginx > /out/etc/npc/nginx-linkage.txt
install -m755 "/sources/LEGO_${TARGETARCH^^}/lego" /out/usr/local/bin/
python3 /build/image/scripts/tini.py install "/downloads/TINI_${TARGETARCH^^}" /out/sbin/tini
cp -a /build/image/rootfs/. /out/
chmod -R go-w /out/etc/nginx /out/usr/share/npc
mkdir -p /out/etc/ssl/certs /out/usr/share/zoneinfo /out/data /out/run /out/tmp
cp /etc/ssl/certs/ca-certificates.crt /out/etc/ssl/certs/
cp -a /usr/share/zoneinfo/. /out/usr/share/zoneinfo/
printf 'npc:x:65532:65532:npc:/data:/sbin/nologin\n' > /out/etc/passwd
printf 'npc:x:65532:\n' > /out/etc/group
chmod 1777 /out/run /out/tmp /out/data
python3 /build/image/scripts/inventory.py
cp /build/image/inventory.json /out/etc/npc/inventory.json
cp /build/image/versions.env /out/etc/npc/versions.env
for component in $COMPONENTS; do
    [[ -d /sources/$component ]] || continue
    mkdir -p "/out/usr/share/licenses/$component"
    find "/sources/$component" -maxdepth 2 -type f \( -iname 'licen[sc]e*' -o -iname copying -o -iname copyright \) \
        -exec cp '{}' "/out/usr/share/licenses/$component/" \;
done
apk info -v > /out/etc/npc/build-packages.txt
