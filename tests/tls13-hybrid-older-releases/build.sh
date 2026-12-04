#!/usr/bin/env bash
# TLS 1.3 hybrid key exchange in older and distribution releases · clones/downloads and builds in /tmp/tls13-older.
# Extended from ../tls13-mlkem-key-exchange/pure/build.sh.
# Usage: bash build.sh <step> [<step> ...]
#   venv | certs | history:<project>          (clone without blobs, only to read the history)
#   openssl:<version>                         e.g. openssl:3.5.0   (tag openssl-<version>)
#   go:<version>                              e.g. go:1.24.0       (official binary from go.dev, sha256 checked)
#   gnutls:<version>:<leancrypto>             e.g. gnutls:3.8.9:1.3.0
#   nss:<version>                             e.g. nss:3.110       (tag NSS_3_110_RTM)
#   rustls:<version>[:<aws-lc-rs>]            e.g. rustls:0.23.27:1.13.1
#   wolfssl:<tag>                             e.g. wolfssl:v5.7.6-stable
# Each step leaves $INST/<name>/VERSION with the exact version and commit. Builds with -j2 at most (J=<n> changes
# it). Nothing that is built here connects anywhere.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
PEER=$HERE/../tls13-mlkem-key-exchange/pure/tls13_peer.py
WORK=/tmp/tls13-older
SRC=$WORK/src; INST=$WORK/inst; DL=$WORK/downloads; HIST=$WORK/history
mkdir -p "$SRC" "$INST" "$WORK/tmp" "$WORK/cache" "$DL" "$HIST"
export TMPDIR=$WORK/tmp GOCACHE=$WORK/cache/go GOPATH=$WORK/cache/gopath GOMODCACHE=$WORK/cache/gomod GOTOOLCHAIN=local \
       GOFLAGS=-modcacherw PIP_CACHE_DIR=$WORK/cache/pip XDG_CACHE_HOME=$WORK/cache \
       CARGO_HOME=$WORK/cache/cargo CARGO_TARGET_DIR=$WORK/cache/cargo-target GOPROXY=off
export PATH=$HOME/.cargo/bin:$WORK/venv/bin:$PATH
J=${J:-2}
# GnuTLS release tarballs: a mirror of the official GnuTLS release area (compare the sha256 recorded in
# $DL/sha256_gnutls-<version>.txt with the values listed in README.md)
GNUTLS_MIRROR="${GNUTLS_MIRROR:-https://www.gnupg.org/ftp/gcrypt/gnutls}"

clone() {  # clone <url> <dir> [<branch|tag>]
  local url=$1 dir=$2 ref=${3:-}
  [ -d "$SRC/$dir/.git" ] && return 0
  if [ -n "$ref" ]; then git clone -q --depth 1 --branch "$ref" "$url" "$SRC/$dir"
  else git clone -q --depth 1 "$url" "$SRC/$dir"; fi
}
commit_of() { git -C "$SRC/$1" log -1 --format='%H %ci'; }

p_venv() {
  [ -x "$WORK/venv/bin/python" ] || python3 -m venv "$WORK/venv"
  "$WORK/venv/bin/pip" install -q --upgrade pip >/dev/null
  # the same versions as in ../tls13-mlkem-key-exchange/pure (cryptography 50.0.2, kyber-py 1.2.0)
  "$WORK/venv/bin/pip" install -q cryptography==50.0.2 kyber-py==1.2.0 meson ninja gyp-next
  "$WORK/venv/bin/pip" freeze > "$INST/venv_freeze.txt"
  cat "$INST/venv_freeze.txt"
}

p_certs() {
  "$WORK/venv/bin/python" -I "$PEER" cert "$WORK/certs"
  cd "$WORK/certs"
  [ -f rsa.key ] || openssl req -x509 -newkey rsa:2048 -nodes -keyout rsa.key -out rsa.crt -days 30 -subj /CN=localhost \
     -addext subjectAltName=DNS:localhost,IP:127.0.0.1 2>/dev/null
  openssl pkcs8 -topk8 -nocrypt -in rsa.key -out rsa.pk8.pem
  openssl pkcs12 -export -in rsa.crt -inkey rsa.key -out rsa.p12 -passout pass: -name server
  ls -l "$WORK/certs"
}

p_history() {  # clone without blobs (history and tags) to date fixes with git log / git tag --contains
  local p=$1 url
  case $p in
    openssl) url=https://github.com/openssl/openssl.git ;;
    go) url=https://go.googlesource.com/go ;;
    gnutls) url=https://gitlab.com/gnutls/gnutls.git ;;
    nss) url=https://github.com/nss-dev/nss.git ;;
    rustls) url=https://github.com/rustls/rustls.git ;;
    wolfssl) url=https://github.com/wolfSSL/wolfssl.git ;;
    leancrypto) url=https://github.com/smuellerDD/leancrypto.git ;;
  esac
  [ -d "$HIST/$p" ] || git clone -q --filter=blob:none --no-checkout "$url" "$HIST/$p"
  git -C "$HIST/$p" log -1 --format="$p %H %ci"
}

p_openssl() {
  local v=$1 n=openssl-$1
  clone https://github.com/openssl/openssl.git "$n" "openssl-$v"
  cd "$SRC/$n"
  [ -f Makefile ] || ./Configure --prefix="$INST/$n" no-shared no-docs no-tests linux-x86_64 >/dev/null
  make -s -j$J build_programs >/dev/null
  mkdir -p "$INST/$n/bin"; cp apps/openssl "$INST/$n/bin/"
  echo "OpenSSL openssl-$v $(commit_of "$n"); $("$INST/$n/bin/openssl" version)" > "$INST/$n/VERSION"
  cat "$INST/$n/VERSION"
}

p_go() {
  local v=$1 n=go-$1 f=go$1.linux-amd64.tar.gz expected actual
  cd "$DL"
  [ -f go_dl.json ] || curl -sSfL -o go_dl.json 'https://go.dev/dl/?mode=json&include=all'
  [ -f "$f" ] || curl -sSfL -o "$f" "https://go.dev/dl/$f"
  expected=$("$WORK/venv/bin/python" -I -c "import json,sys
for r in json.load(open('go_dl.json')):
    for x in r['files']:
        if x['filename'] == sys.argv[1]: print(x['sha256'])" "$f")
  actual=$(sha256sum "$f" | cut -d' ' -f1)
  [ -n "$expected" ] && [ "$expected" = "$actual" ] || { echo "!! sha256 of $f does not match ($actual / $expected)"; exit 1; }
  if [ ! -x "$INST/$n/goroot/bin/go" ]; then mkdir -p "$INST/$n"; tar -C "$INST/$n" -xzf "$f"; mv "$INST/$n/go" "$INST/$n/goroot"; fi
  rm -rf "$WORK/go_tls-$v"; mkdir -p "$WORK/go_tls-$v"; cp "$HERE"/go_tls/*.go "$WORK/go_tls-$v/"
  cd "$WORK/go_tls-$v"
  export GOROOT=$INST/$n/goroot
  "$GOROOT/bin/go" mod init go_tls >/dev/null 2>&1
  # Since Go 1.26, "go mod init" writes the previous version (go 1.25.0) and with it the GODEBUG settings of that
  # version (tlssecpmlkem=0: no NIST-curve hybrids). The version of the compiler itself is set instead.
  "$GOROOT/bin/go" mod edit -go="$v"
  "$GOROOT/bin/go" build -o "$INST/$n/bin/go_tls" .
  echo "Go $("$GOROOT/bin/go" version | cut -d' ' -f3-) (official binary $f, sha256 $actual); go.mod: $(grep '^go ' go.mod)" > "$INST/$n/VERSION"
  cat "$INST/$n/VERSION"
}

p_gnutls() {  # gnutls:<version>:<leancrypto>; nettle 3.10.x
  local gv=$1 lv=$2 nv=${NETTLE_V:-3.10.1} n=gnutls-$1
  local NI=$INST/nettle-$nv LI=$INST/leancrypto-$lv
  cd "$DL"
  [ -f nettle-$nv.tar.gz ] || curl -sSfLO https://ftp.gnu.org/gnu/nettle/nettle-$nv.tar.gz
  [ -f leancrypto-$lv.tar.gz ] || curl -sSfL -o leancrypto-$lv.tar.gz https://github.com/smuellerDD/leancrypto/archive/refs/tags/v$lv.tar.gz
  [ -f gnutls-$gv.tar.xz ] || curl -sSfLO "$GNUTLS_MIRROR/v${gv%.*}/gnutls-$gv.tar.xz"
  sha256sum nettle-$nv.tar.gz leancrypto-$lv.tar.gz gnutls-$gv.tar.xz > "$DL/sha256_$n.txt"
  if [ ! -f "$NI/lib/libnettle.so" ]; then
    rm -rf "$SRC/nettle-$nv"; tar -C "$SRC" -xzf nettle-$nv.tar.gz; cd "$SRC/nettle-$nv"
    ./configure -q --prefix="$NI" --libdir="$NI/lib" --disable-documentation --disable-openssl >/dev/null
    make -s -j$J >/dev/null 2>&1 && make -s install >/dev/null 2>&1; cd "$DL"
  fi
  if [ ! -d "$LI/lib" ]; then
    rm -rf "$SRC/leancrypto-$lv"; tar -C "$SRC" -xzf leancrypto-$lv.tar.gz; cd "$SRC/leancrypto-$lv"
    meson setup build --prefix="$LI" --libdir=lib --buildtype=release >/dev/null
    ninja -j$J -C build >/dev/null && ninja -C build install >/dev/null; cd "$DL"
  fi
  rm -rf "$SRC/$n"; tar -C "$SRC" -xJf gnutls-$gv.tar.xz; cd "$SRC/$n"
  local opts="--with-leancrypto --without-p11-kit --with-included-libtasn1 --with-included-unistring --disable-doc --disable-tests --disable-cxx --disable-guile --without-tpm --without-tpm2 --without-zstd --without-brotli --disable-nls"
  PKG_CONFIG_PATH="$NI/lib/pkgconfig:$LI/lib/pkgconfig" \
    ./configure -q --prefix="$INST/$n" --libdir="$INST/$n/lib" $opts \
    LDFLAGS="-Wl,-rpath,$NI/lib -Wl,-rpath,$LI/lib -Wl,-rpath,$INST/$n/lib" >/dev/null
  make -s -j$J >/dev/null 2>&1 && make -s install >/dev/null 2>&1
  echo "GnuTLS $gv (tarball, sha256 $(grep gnutls "$DL/sha256_$n.txt" | cut -c1-16)...); leancrypto v$lv; nettle $nv; configure $opts" > "$INST/$n/VERSION"
  "$INST/$n/bin/gnutls-cli" --version | head -1 >> "$INST/$n/VERSION"
  cat "$INST/$n/VERSION"
}

p_nss() {  # nss:<3.xxx> -> tag NSS_3_xxx_RTM (or NSS_3_xxx_y_RTM)
  local v=$1 n=nss-$1 t nv
  t="NSS_$(echo "$v" | tr . _)_RTM"
  clone https://github.com/nss-dev/nss.git "$n/nss" "$t"
  nv=$(head -1 "$SRC/$n/nss/automation/release/nspr-version.txt")
  if [ ! -d "$SRC/$n/nspr" ]; then
    cd "$DL"; [ -f "nspr-$nv.tar.gz" ] || curl -sSfLO "https://ftp.mozilla.org/pub/nspr/releases/v$nv/src/nspr-$nv.tar.gz"
    rm -rf "nspr-$nv"; tar xzf "nspr-$nv.tar.gz"; mv "nspr-$nv/nspr" "$SRC/$n/nspr"
  fi
  mkdir -p "$WORK/ninja_nss"
  # softokn3 and freeblpriv3 are loaded with dlopen: if they are not built, NSS silently loads the softoken of the
  # system (the build pitfall described in ../tls13-mlkem-key-exchange/pure)
  printf '#!/bin/sh\nexec %s "$@" selfserv tstclnt certutil pk12util softokn3 freeblpriv3\n' "$WORK/venv/bin/ninja" > "$WORK/ninja_nss/ninja"
  chmod +x "$WORK/ninja_nss/ninja"
  cd "$SRC/$n/nss"
  PATH="$WORK/ninja_nss:$PATH" ./build.sh -o -g -j $J >/dev/null 2>&1
  mkdir -p "$INST/$n"; rm -rf "$INST/$n/dist"; cp -rL "$SRC/$n/dist/Release" "$INST/$n/dist"
  ls "$INST/$n/dist/lib/libsoftokn3.so" "$INST/$n/dist/lib/libfreeblpriv3.so"
  echo "NSS $t $(commit_of "$n/nss") ($(grep -m1 '#define NSS_VERSION ' lib/nss/nss.h | cut -d'"' -f2)); NSPR $nv" > "$INST/$n/VERSION"
  cat "$INST/$n/VERSION"
}

p_rustls() {  # rustls:<version>[:<aws-lc-rs>]
  local v=$1 al=${2:-} n=rustls-$1 g=groups_min.rs
  rm -rf "$WORK/rustls_tls-$v"; mkdir -p "$WORK/rustls_tls-$v/src"
  cp "$HERE/rustls_tls/src/main.rs" "$WORK/rustls_tls-$v/src/"
  [ -n "${RUSTLS_GROUPS:-}" ] && g=$RUSTLS_GROUPS
  cp "$HERE/rustls_tls/$g" "$WORK/rustls_tls-$v/src/groups.rs"
  printf '[package]\nname = "rustls_tls"\nversion = "0.1.0"\nedition = "2021"\npublish = false\n\n[dependencies]\nrustls = "=%s"\n\n[profile.release]\ndebug = false\n' "$v" > "$WORK/rustls_tls-$v/Cargo.toml"
  cd "$WORK/rustls_tls-$v"
  cargo generate-lockfile -q
  [ -n "$al" ] && cargo update -q -p aws-lc-rs --precise "$al"
  CARGO_TARGET_DIR=$WORK/cache/cargo-target-$v cargo build -q --release -j$J
  mkdir -p "$INST/$n/bin"; cp "$WORK/cache/cargo-target-$v/release/rustls_tls" "$INST/$n/bin/"
  echo "rustls: $(cargo tree -q -e normal --prefix none 2>/dev/null | grep -E '^(rustls|aws-lc-rs) ' | sort -u | tr '\n' ';') $(rustc --version); groups: $g" > "$INST/$n/VERSION"
  cat "$INST/$n/VERSION"
}

p_wolfssl() {  # wolfssl:<tag>; extra options in WOLF_OPTS
  local t=$1 n=wolfssl-$1
  clone https://github.com/wolfSSL/wolfssl.git "$n" "$t"
  cd "$SRC/$n"
  local opts="--enable-tls13 --enable-curve25519 --enable-ecc --disable-shared --enable-static ${WOLF_OPTS:---enable-mlkem}"
  [ -f configure ] || ./autogen.sh >/dev/null 2>&1
  ./configure --prefix="$INST/$n" $opts >/dev/null
  make -s -j$J examples/server/server examples/client/client >/dev/null
  mkdir -p "$INST/$n/bin"; cp examples/server/server examples/client/client "$INST/$n/bin/"
  echo "wolfSSL $t $(commit_of "$n") ($(grep -m1 'LIBWOLFSSL_VERSION_STRING' wolfssl/version.h | cut -d'"' -f2)); configure $opts" > "$INST/$n/VERSION"
  cat "$INST/$n/VERSION"
}

for p in "$@"; do
  echo "=== $p $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
  IFS=: read -r step a1 a2 <<< "$p"
  "p_$step" ${a1:+"$a1"} ${a2:+"$a2"}
  echo "=== done $p $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
done
