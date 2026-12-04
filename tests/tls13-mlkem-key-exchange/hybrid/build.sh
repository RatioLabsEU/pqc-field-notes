#!/usr/bin/env bash
# Hybrid key exchange tests · builds each implementation in $WORK (default /tmp/tls13-hybrid).
# Usage: bash build.sh <impl> [<impl> ...]
#   impl: tools openssl-3.5 openssl-master boringssl wolfssl gnutls go rustls nss botan certs
# Each function leaves the server binary in $INST/<impl>/ and writes $INST/<impl>/VERSION (version, commit and build
# options), which the log header copies later.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/common.sh"
J=${J:-2}
GNUTLS_MIRROR="${GNUTLS_MIRROR:-https://www.gnupg.org/ftp/gcrypt/gnutls}"

version() { local impl=$1; shift; mkdir -p "$INST/$impl"; printf '%s\n' "$@" > "$INST/$impl/VERSION"; }

b_tools() {
  # tlsfuzzer and tlslite-ng from git, in a virtual environment inside $WORK
  clone_repo https://github.com/tlsfuzzer/tlsfuzzer.git tlsfuzzer
  clone_repo https://github.com/tlsfuzzer/tlslite-ng.git tlslite-ng
  [ -x "$WORK/venv/bin/python" ] || python3 -m venv "$WORK/venv"
  "$WORK/venv/bin/pip" install -q --no-cache-dir ecdsa kyber-py
  "$WORK/venv/bin/pip" install -q --no-cache-dir "$SRC/tlslite-ng"
  version tools \
    "tlsfuzzer $(commit_of tlsfuzzer)" \
    "tlslite-ng $(commit_of tlslite-ng) ($("$WORK/venv/bin/python" -c 'import tlslite; print(tlslite.__version__)'))" \
    "python $("$WORK/venv/bin/python" -V 2>&1 | cut -d' ' -f2), $("$WORK/venv/bin/pip" freeze | grep -i -E '^(ecdsa|kyber-py)==' | tr '\n' ' ')"
}

b_certs() {
  # Self-signed RSA-2048 and ECDSA P-256, CN=localhost, for every server
  local o=/usr/bin/openssl
  cd "$CERTS"
  [ -f rsa.key ] || $o req -x509 -newkey rsa:2048 -nodes -keyout rsa.key -out rsa.crt -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 2>/dev/null
  [ -f ec.key ] || $o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ec.key -out ec.crt -days 30 -subj /CN=localhost -addext subjectAltName=DNS:localhost,IP:127.0.0.1 2>/dev/null
  $o pkcs8 -topk8 -nocrypt -in rsa.key -out rsa.pk8.pem
  $o pkcs12 -export -in rsa.crt -inkey rsa.key -out rsa.p12 -passout pass: -name server
  ls -l "$CERTS"
}

b_openssl() {  # b_openssl <impl> <tag|master>
  local impl=$1 ref=$2
  if [ "$ref" = master ]; then clone_repo https://github.com/openssl/openssl.git "$impl"
  else clone_repo https://github.com/openssl/openssl.git "$impl" "$ref"; fi
  cd "$SRC/$impl"
  local opts="no-shared no-docs no-tests linux-x86_64"
  [ -f Makefile ] || ./Configure --prefix="$INST/$impl" $opts >/dev/null
  make -s -j"$J" build_programs >/dev/null
  mkdir -p "$INST/$impl/bin"; cp apps/openssl "$INST/$impl/bin/"
  version "$impl" "OpenSSL $ref, commit $(commit_of "$impl")" "$("$INST/$impl/bin/openssl" version)" "Configure $opts"
}
b_openssl-3.5()    { b_openssl openssl-3.5 openssl-3.5.9; }
b_openssl-master() { b_openssl openssl-master master; }

b_boringssl() {
  clone_repo https://boringssl.googlesource.com/boringssl boringssl
  cd "$SRC/boringssl"
  cmake -S . -B build -DCMAKE_BUILD_TYPE=Release >/dev/null
  make -s -C build -j"$J" bssl >/dev/null
  mkdir -p "$INST/boringssl/bin"; cp build/bssl "$INST/boringssl/bin/"
  version boringssl "BoringSSL main, commit $(commit_of boringssl)" "cmake Release, target bssl"
}

b_wolfssl() {
  clone_repo https://github.com/wolfSSL/wolfssl.git wolfssl
  cd "$SRC/wolfssl"
  local opts="--enable-tls13 --enable-mlkem --enable-curve25519 --enable-ecc --enable-secure-renegotiation-info --disable-shared --enable-static --enable-debug-trace-errcodes=no"
  [ -f configure ] || ./autogen.sh >/dev/null 2>&1
  [ -f Makefile ] || ./configure --prefix="$INST/wolfssl" $opts >/dev/null
  make -s -j"$J" examples/server/server examples/client/client >/dev/null
  mkdir -p "$INST/wolfssl/bin"; cp examples/server/server examples/client/client "$INST/wolfssl/bin/" 2>/dev/null || \
    cp examples/server/.libs/server examples/client/.libs/client "$INST/wolfssl/bin/"
  version wolfssl "wolfSSL master, commit $(commit_of wolfssl) ($(grep -m1 'LIBWOLFSSL_VERSION_STRING' wolfssl/version.h | cut -d'"' -f2))" "configure $opts"
}

b_go() {
  # Our own program (go_tls/main.go) on the crypto/tls of the installed Go
  mkdir -p "$WORK/go_tls"; cp "$HERE/go_tls/main.go" "$WORK/go_tls/"
  cd "$WORK/go_tls"; [ -f go.mod ] || go mod init go_tls >/dev/null 2>&1
  go build -o "$INST/go/bin/go_tls" .
  version go "Go $(go version | cut -d' ' -f3-), crypto/tls from the standard library" "program: tests/tls13-mlkem-key-exchange/hybrid/go_tls/main.go"
}

b_rustls() {
  # Our own program (rustls_tls/) on rustls =0.23.46 with aws-lc-rs (crates.io)
  rm -rf "$WORK/rustls_tls"; cp -r "$HERE/rustls_tls" "$WORK/rustls_tls"
  cd "$WORK/rustls_tls"
  cargo build -q --release
  mkdir -p "$INST/rustls/bin"; cp "$CARGO_TARGET_DIR/release/rustls_tls" "$INST/rustls/bin/"
  local v; v=$(cargo tree -q -e normal --prefix none 2>/dev/null | grep -E '^(rustls|aws-lc-rs) ' | sort -u | tr '\n' ';')
  version rustls "rustls (crates.io) with aws-lc-rs: $v" "$(rustc --version)" "program: tests/tls13-mlkem-key-exchange/hybrid/rustls_tls/"
}

b_nss() {
  # NSS master (GitHub mirror) + NSPR 4.41 (the version that automation/release/nspr-version.txt asks for)
  clone_repo https://github.com/nss-dev/nss.git nss
  local nv; nv=$(head -1 "$SRC/nss/automation/release/nspr-version.txt")
  if [ ! -d "$SRC/nspr" ]; then
    mkdir -p "$WORK/downloads"; cd "$WORK/downloads"
    curl -sSfLO "https://ftp.mozilla.org/pub/nspr/releases/v$nv/src/nspr-$nv.tar.gz"
    tar xzf "nspr-$nv.tar.gz"; mv "nspr-$nv/nspr" "$SRC/nspr"
  fi
  "$WORK/venv/bin/pip" install -q --no-cache-dir gyp-next ninja
  # selfserv and tstclnt are only generated with the tests enabled; to avoid building the gtests, a ninja wrapper
  # asks only for the targets we need. softokn3 and freeblpriv3 are loaded with dlopen: if they are not built, NSS
  # silently loads the system softoken, which may not have ML-KEM, and the control fails with SEC_ERROR_NO_TOKEN
  mkdir -p "$WORK/ninja_nss"
  printf '#!/bin/sh\nexec %s "$@" selfserv tstclnt certutil pk12util softokn3 freeblpriv3\n' "$WORK/venv/bin/ninja" > "$WORK/ninja_nss/ninja"
  chmod +x "$WORK/ninja_nss/ninja"
  cd "$SRC/nss"
  PATH="$WORK/ninja_nss:$PATH" ./build.sh -o -g -j "$J" >/dev/null 2>&1
  mkdir -p "$INST/nss"; rm -rf "$INST/nss/dist"; cp -rL "$SRC/dist/Release" "$INST/nss/dist"
  ls "$INST/nss/dist/bin/selfserv" "$INST/nss/dist/bin/tstclnt" >/dev/null
  b_nssdb
  version nss "NSS master, commit $(commit_of nss) ($(grep -m1 '#define NSS_VERSION ' lib/nss/nss.h | cut -d'"' -f2))" "NSPR $nv (tarball from ftp.mozilla.org)" "build.sh -o (gyp+ninja; targets selfserv tstclnt certutil pk12util softokn3 freeblpriv3)"
}

b_nssdb() {
  # certificate database for selfserv (self-signed RSA certificate, nickname "server")
  rm -rf "$WORK/nssdb"; mkdir -p "$WORK/nssdb"
  LD_LIBRARY_PATH="$INST/nss/dist/lib" "$INST/nss/dist/bin/certutil" -N -d "sql:$WORK/nssdb" --empty-password
  LD_LIBRARY_PATH="$INST/nss/dist/lib" "$INST/nss/dist/bin/pk12util" -i "$CERTS/rsa.p12" -d "sql:$WORK/nssdb" -W "" >/dev/null
}

b_botanpolicy() {
  # Botan server policy: the three hybrids and the classical groups, TLS 1.2 and 1.3
  printf '%s\n' "allow_tls12 = true" "allow_tls13 = true" \
    "key_exchange_groups = x25519/ML-KEM-768 secp256r1/ML-KEM-768 secp384r1/ML-KEM-1024 x25519 secp256r1 secp384r1" \
    > "$WORK/botan_policy.txt"
}

b_botan() {
  clone_repo https://github.com/randombit/botan.git botan
  cd "$SRC/botan"
  local opts="--without-documentation --build-targets=static,cli --disable-shared-library"
  [ -f Makefile ] || ./configure.py --prefix="$INST/botan" $opts >/dev/null
  make -s -j"$J" >/dev/null
  mkdir -p "$INST/botan/bin"; cp botan "$INST/botan/bin/"
  b_botanpolicy
  version botan "Botan master, commit $(commit_of botan) ($("$INST/botan/bin/botan" version --full | head -1))" "configure.py $opts"
}

b_gnutls() {
  # GnuTLS 3.8.14 (latest release) with leancrypto v1.9.1 (ML-KEM) and nettle 3.10.2 (GnuTLS needs >= 3.10;
  # Ubuntu 24.04 ships 3.9.1). Release tarballs; GnuTLS from $GNUTLS_MIRROR, a mirror of the official GnuTLS release
  # area. Their sha256 is written to $WORK/downloads/sha256.txt.
  local gv=3.8.14 nv=3.10.2 lv=1.9.1 D="$WORK/downloads"
  mkdir -p "$D"; cd "$D"
  [ -f nettle-$nv.tar.gz ] || curl -sSfLO https://ftp.gnu.org/gnu/nettle/nettle-$nv.tar.gz
  [ -f leancrypto-$lv.tar.gz ] || curl -sSfL -o leancrypto-$lv.tar.gz https://github.com/smuellerDD/leancrypto/archive/refs/tags/v$lv.tar.gz
  [ -f gnutls-$gv.tar.xz ] || curl -sSfLO "$GNUTLS_MIRROR/v3.8/gnutls-$gv.tar.xz"
  sha256sum nettle-$nv.tar.gz leancrypto-$lv.tar.gz gnutls-$gv.tar.xz > "$D/sha256.txt"
  "$WORK/venv/bin/pip" install -q --no-cache-dir meson ninja
  # nettle
  rm -rf nettle-$nv; tar xzf nettle-$nv.tar.gz; cd nettle-$nv
  ./configure -q --prefix="$INST/nettle" --libdir="$INST/nettle/lib" --disable-documentation --disable-openssl >/dev/null
  make -s -j"$J" >/dev/null 2>&1 && make -s install >/dev/null 2>&1; cd "$D"
  # leancrypto
  rm -rf leancrypto-$lv; tar xzf leancrypto-$lv.tar.gz; cd leancrypto-$lv
  meson setup build --prefix="$INST/leancrypto" --libdir=lib --buildtype=release >/dev/null
  ninja -C build >/dev/null && ninja -C build install >/dev/null; cd "$D"
  # gnutls
  rm -rf gnutls-$gv; tar xJf gnutls-$gv.tar.xz; cd gnutls-$gv
  local opts="--with-leancrypto --without-p11-kit --with-included-libtasn1 --with-included-unistring --disable-doc --disable-tests --disable-cxx --disable-guile --without-tpm --without-tpm2 --without-zstd --without-brotli --disable-nls"
  PKG_CONFIG_PATH="$INST/nettle/lib/pkgconfig:$INST/leancrypto/lib/pkgconfig" \
    ./configure -q --prefix="$INST/gnutls" --libdir="$INST/gnutls/lib" $opts \
    LDFLAGS="-Wl,-rpath,$INST/nettle/lib -Wl,-rpath,$INST/leancrypto/lib" >/dev/null
  make -s -j"$J" >/dev/null 2>&1 && make -s install >/dev/null 2>&1
  version gnutls "GnuTLS $gv (release tarball, sha256 $(grep gnutls "$D/sha256.txt" | cut -c1-16)...)" \
    "leancrypto v$lv, nettle $nv" "configure $opts" "$("$INST/gnutls/bin/gnutls-cli" --version | head -1)"
}

for impl in "$@"; do
  echo "=== build $impl $(date '+%d-%m-%Y %H:%M')"
  "b_$impl"
  echo "=== done $impl $(date '+%d-%m-%Y %H:%M')"
done
