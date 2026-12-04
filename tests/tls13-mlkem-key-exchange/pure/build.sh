#!/usr/bin/env bash
# Pure ML-KEM in TLS 1.3 · clones and builds in /tmp/tls13-pure (independent of ../hybrid and ../recheck).
# Usage: bash build.sh <step> [<step> ...]
#   steps: venv clones openssl-master openssl-3.6 openssl-3.5 boringssl wolfssl
#          gnutls go rustls nss botan certs
# Each step leaves $I/<name>/VERSION with the exact commit or version.
# Builds with -j2 at most (set J to change it).
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
B=/tmp/tls13-pure
S=$B/src; I=$B/inst; D=$B/downloads
mkdir -p "$S" "$I" "$B/tmp" "$B/cache" "$D"
export TMPDIR=$B/tmp GOCACHE=$B/cache/go GOPATH=$B/cache/gopath GOMODCACHE=$B/cache/gomod GOTOOLCHAIN=local \
       GOFLAGS=-modcacherw PIP_CACHE_DIR=$B/cache/pip XDG_CACHE_HOME=$B/cache \
       CARGO_HOME=$B/cache/cargo CARGO_TARGET_DIR=$B/cache/cargo-target
export PATH=$HOME/.cargo/bin:$B/venv/bin:$PATH
J=${J:-2}
GNUTLS_MIRROR="${GNUTLS_MIRROR:-https://www.gnupg.org/ftp/gcrypt/gnutls}"   # mirror of the official GnuTLS release area

clone() {  # clone <url> <dir> [<branch|tag>]
  local url=$1 dir=$2 ref=${3:-}
  [ -d "$S/$dir/.git" ] && return 0
  if [ -n "$ref" ]; then git clone -q --depth 1 --branch "$ref" "$url" "$S/$dir"
  else git clone -q --depth 1 "$url" "$S/$dir"; fi
}
commit() { git -C "$S/$1" log -1 --format='%H %ci'; }
latest() {  # latest <url> <pattern>: the highest tag (no alphas, betas or rc)
  git ls-remote --tags "$1" "refs/tags/$2" | grep -v '\^{}' | awk -F/ '{print $3}' | grep -v -E 'alpha|beta|rc|pre' | sort -V | tail -1
}

p_venv() {
  [ -x "$B/venv/bin/python" ] || python3 -m venv "$B/venv"
  "$B/venv/bin/pip" install -q --upgrade pip >/dev/null
  "$B/venv/bin/pip" install -q cryptography kyber-py meson ninja gyp-next
  "$B/venv/bin/pip" freeze > "$I/venv_freeze.txt"
  cat "$I/venv_freeze.txt"
}

p_clones() {
  clone https://github.com/openssl/openssl.git openssl-master
  clone https://boringssl.googlesource.com/boringssl boringssl
  clone https://github.com/wolfSSL/wolfssl.git wolfssl
  clone https://github.com/nss-dev/nss.git nss
  clone https://github.com/randombit/botan.git botan
  clone https://github.com/Mbed-TLS/mbedtls.git mbedtls
  for d in openssl-master boringssl wolfssl nss botan mbedtls; do echo "$d $(commit $d)"; done
}

openssl_build() {  # openssl_build <name> [<tag>]
  local n=$1 ref=${2:-}
  clone https://github.com/openssl/openssl.git "$n" "$ref"
  cd "$S/$n"
  [ -f Makefile ] || ./Configure --prefix="$I/$n" no-shared no-docs no-tests linux-x86_64 >/dev/null
  make -s -j$J build_programs >/dev/null
  mkdir -p "$I/$n/bin"; cp apps/openssl "$I/$n/bin/"
  echo "OpenSSL ${ref:-master} $(commit "$n"); $("$I/$n/bin/openssl" version)" > "$I/$n/VERSION"
}
p_openssl-master() { openssl_build openssl-master; }
p_openssl-3.6() { openssl_build openssl-3.6 "$(latest https://github.com/openssl/openssl.git 'openssl-3.6.*')"; }
p_openssl-3.5() { openssl_build openssl-3.5 "$(latest https://github.com/openssl/openssl.git 'openssl-3.5.*')"; }

p_boringssl() {
  clone https://boringssl.googlesource.com/boringssl boringssl
  cmake -S "$S/boringssl" -B "$S/boringssl/build" -DCMAKE_BUILD_TYPE=Release >/dev/null
  make -s -C "$S/boringssl/build" -j$J bssl >/dev/null
  mkdir -p "$I/boringssl/bin"; cp "$S/boringssl/build/bssl" "$I/boringssl/bin/"
  echo "BoringSSL main $(commit boringssl)" > "$I/boringssl/VERSION"
}

p_wolfssl() {
  clone https://github.com/wolfSSL/wolfssl.git wolfssl
  cd "$S/wolfssl"
  # --enable-tls-mlkem-standalone: without it wolfSSL neither offers nor accepts pure ML-KEM in TLS
  # (WOLFSSL_TLS_NO_MLKEM_STANDALONE; "default: disabled" in configure.ac)
  local opts="--enable-tls13 --enable-mlkem --enable-tls-mlkem-standalone --enable-curve25519 --enable-ecc --disable-shared --enable-static"
  [ -f configure ] || ./autogen.sh >/dev/null 2>&1
  ./configure --prefix="$I/wolfssl" $opts >/dev/null
  make -s clean >/dev/null 2>&1 || true
  make -s -j${JW:-$J} examples/server/server examples/client/client >/dev/null
  mkdir -p "$I/wolfssl/bin"; cp examples/server/server examples/client/client "$I/wolfssl/bin/"
  echo "wolfSSL master $(commit wolfssl) ($(grep -m1 'LIBWOLFSSL_VERSION_STRING' wolfssl/version.h | cut -d'"' -f2)); configure $opts" > "$I/wolfssl/VERSION"
}

p_gnutls() {
  # GnuTLS: latest release (GNUTLS_V), with leancrypto (ML-KEM) and nettle >= 3.10
  local gv=${GNUTLS_V:-3.8.14} nv=3.10.2 lv=${LEAN_V:-1.9.1}
  cd "$D"
  [ -f nettle-$nv.tar.gz ] || curl -sSfLO https://ftp.gnu.org/gnu/nettle/nettle-$nv.tar.gz
  [ -f leancrypto-$lv.tar.gz ] || curl -sSfL -o leancrypto-$lv.tar.gz https://github.com/smuellerDD/leancrypto/archive/refs/tags/v$lv.tar.gz
  [ -f gnutls-$gv.tar.xz ] || curl -sSfLO "$GNUTLS_MIRROR/v3.8/gnutls-$gv.tar.xz"
  sha256sum nettle-$nv.tar.gz leancrypto-$lv.tar.gz gnutls-$gv.tar.xz > "$D/sha256_gnutls.txt"
  if [ ! -f "$I/nettle/lib/libnettle.so" ]; then
    rm -rf nettle-$nv; tar xzf nettle-$nv.tar.gz; cd nettle-$nv
    ./configure -q --prefix="$I/nettle" --libdir="$I/nettle/lib" --disable-documentation --disable-openssl >/dev/null
    make -s -j$J >/dev/null 2>&1 && make -s install >/dev/null 2>&1; cd "$D"
  fi
  if [ ! -d "$I/leancrypto/lib" ]; then
    rm -rf leancrypto-$lv; tar xzf leancrypto-$lv.tar.gz; cd leancrypto-$lv
    meson setup build --prefix="$I/leancrypto" --libdir=lib --buildtype=release >/dev/null
    ninja -j$J -C build >/dev/null && ninja -C build install >/dev/null; cd "$D"
  fi
  rm -rf gnutls-$gv; tar xJf gnutls-$gv.tar.xz; cd gnutls-$gv
  local opts="--with-leancrypto --without-p11-kit --with-included-libtasn1 --with-included-unistring --disable-doc --disable-tests --disable-cxx --disable-guile --without-tpm --without-tpm2 --without-zstd --without-brotli --disable-nls"
  PKG_CONFIG_PATH="$I/nettle/lib/pkgconfig:$I/leancrypto/lib/pkgconfig" \
    ./configure -q --prefix="$I/gnutls" --libdir="$I/gnutls/lib" $opts \
    LDFLAGS="-Wl,-rpath,$I/nettle/lib -Wl,-rpath,$I/leancrypto/lib" >/dev/null
  make -s -j$J >/dev/null 2>&1 && make -s install >/dev/null 2>&1
  echo "GnuTLS $gv (tarball, sha256 $(grep gnutls "$D/sha256_gnutls.txt" | cut -c1-16)...); leancrypto v$lv; nettle $nv" > "$I/gnutls/VERSION"
}

p_go() {
  mkdir -p "$B/go_tls"; cp "$HERE/go_tls/main.go" "$B/go_tls/"
  cd "$B/go_tls"; [ -f go.mod ] || go mod init go_tls >/dev/null 2>&1
  go build -o "$I/go/bin/go_tls" .
  echo "Go $(go version | cut -d' ' -f3-), crypto/tls from the standard library" > "$I/go/VERSION"
}

p_rustls() {
  rm -rf "$B/rustls_tls"; cp -r "$HERE/rustls_tls" "$B/rustls_tls"
  cd "$B/rustls_tls"
  cargo build -q --release -j$J
  mkdir -p "$I/rustls/bin"; cp "$CARGO_TARGET_DIR/release/rustls_tls" "$I/rustls/bin/"
  echo "rustls with aws-lc-rs: $(cargo tree -q -e normal --prefix none 2>/dev/null | grep -E '^(rustls|aws-lc-rs) ' | sort -u | tr '\n' ';') $(rustc --version)" > "$I/rustls/VERSION"
}

p_nss() {
  clone https://github.com/nss-dev/nss.git nss
  local nv; nv=$(head -1 "$S/nss/automation/release/nspr-version.txt")
  if [ ! -d "$S/nspr" ]; then
    cd "$D"; curl -sSfLO "https://ftp.mozilla.org/pub/nspr/releases/v$nv/src/nspr-$nv.tar.gz"
    tar xzf "nspr-$nv.tar.gz"; mv "nspr-$nv/nspr" "$S/nspr"
  fi
  mkdir -p "$B/ninja_nss"
  # softokn3 and freeblpriv3 are loaded with dlopen (they are not link dependencies): if they are not requested, NSS
  # silently loads the system softoken (Ubuntu, NSS 3.98, without ML-KEM-1024). Our first attempt (26-11-2026) did that.
  printf '#!/bin/sh\nexec %s "$@" selfserv tstclnt certutil pk12util softokn3 freeblpriv3\n' "$B/venv/bin/ninja" > "$B/ninja_nss/ninja"
  chmod +x "$B/ninja_nss/ninja"
  cd "$S/nss"
  PATH="$B/ninja_nss:$PATH" ./build.sh -o -g -j $J >/dev/null 2>&1
  mkdir -p "$I/nss"; rm -rf "$I/nss/dist"; cp -rL "$S/dist/Release" "$I/nss/dist"
  ls "$I/nss/dist/lib/libsoftokn3.so" "$I/nss/dist/lib/libfreeblpriv3.so"
  echo "NSS master $(commit nss) ($(grep -m1 '#define NSS_VERSION ' lib/nss/nss.h | cut -d'"' -f2)); NSPR $nv" > "$I/nss/VERSION"
}

p_botan() {
  clone https://github.com/randombit/botan.git botan
  cd "$S/botan"
  local opts="--without-documentation --build-targets=static,cli --disable-shared-library"
  [ -f Makefile ] || ./configure.py --prefix="$I/botan" $opts >/dev/null
  make -s -j$J >/dev/null
  mkdir -p "$I/botan/bin"; cp botan "$I/botan/bin/"
  echo "Botan master $(commit botan) ($("$I/botan/bin/botan" version --full | head -1)); configure.py $opts" > "$I/botan/VERSION"
}

p_certs() {
  # certificates: ECDSA P-256 (tls13_peer.py) and RSA-2048 (servers under test), CN=localhost
  "$B/venv/bin/python" -I "$HERE/tls13_peer.py" cert "$B/certs"
  cd "$B/certs"
  [ -f rsa.key ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa.key -out rsa.crt -days 30 -subj /CN=localhost \
     -addext subjectAltName=DNS:localhost,IP:127.0.0.1 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in rsa.key -out rsa.pk8.pem
  openssl pkcs12 -export -in rsa.crt -inkey rsa.key -out rsa.p12 -passout pass: -name server
  ls -l "$B/certs"
}

for p in "$@"; do
  echo "=== $p $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
  "p_$p"
  echo "=== done $p $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
done
