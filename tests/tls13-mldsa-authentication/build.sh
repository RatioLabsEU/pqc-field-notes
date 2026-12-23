#!/usr/bin/env bash
# ML-DSA authentication in TLS 1.3 · build in /tmp/tls13-mldsa.
# Reuses READ-ONLY the binaries and libraries that ../tls13-mlkem-key-exchange/pure/build.sh leaves in /tmp/tls13-pure
# (inst/ and src/*/build): OpenSSL master/3.6.5/3.5.9, BoringSSL and NSS, and the crate registry and Cargo.lock of its
# rustls program. Builds here what is new: GnuTLS 3.8.14, our own Go and rustls programs, a BoringSSL server with
# ML-DSA client authentication, wolfSSL with --enable-mldsa (v5.9.6-stable, and v5.9.4-stable as the release before
# its fix), and the certificates.
# Usage: bash build.sh <step> [<step> ...]
#   steps: venv certs gnutls go rustls boringssl-srv wolfssl wolfssl-5.9.4
# GNUTLS_MIRROR chooses where the GnuTLS release tarball is downloaded from (a mirror of the official GnuTLS release
# area by default; compare the sha256 written to $D/sha256_gnutls.txt with the one given in README.md).
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -euo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
W=/tmp/tls13-mldsa; PURE=/tmp/tls13-pure
S=$W/src; I=$W/inst; D=$W/downloads
mkdir -p "$S" "$I" "$W/tmp" "$W/cache" "$D" "$W/bin"
export TMPDIR=$W/tmp GOCACHE=$W/cache/go GOPATH=$W/cache/gopath GOMODCACHE=$W/cache/gomod GOTOOLCHAIN=local \
       GOFLAGS=-modcacherw PIP_CACHE_DIR=$W/cache/pip XDG_CACHE_HOME=$W/cache \
       CARGO_HOME=$W/cache/cargo CARGO_TARGET_DIR=$W/cache/cargo-target
export PATH=$HOME/.cargo/bin:$W/venv/bin:$PATH
J=${J:-2}
OSSL=$PURE/inst/openssl-master/bin/openssl
GNUTLS_MIRROR="${GNUTLS_MIRROR:-https://www.gnupg.org/ftp/gcrypt/gnutls}"

p_venv() {
  [ -x "$W/venv/bin/python" ] || python3 -m venv "$W/venv"
  "$W/venv/bin/pip" install -q cryptography dilithium-py meson ninja
  "$W/venv/bin/pip" freeze > "$I/venv_freeze.txt"
  cat "$I/venv_freeze.txt"
}

p_certs() {
  rm -rf "$W/certs"
  "$W/venv/bin/python" -I "$HERE/tls13_mldsa_peer.py" certs "$W/certs"
  cd "$W/certs"
  echo "--- check with OpenSSL master (verify against the root of its level)"
  for n in 44 65 87 ec; do
    for v in "" _null_spki _null_sig _ku; do
      [ -f leaf$n$v.pem ] || continue
      echo "leaf$n$v: $($OSSL verify -CAfile root$n.pem -purpose sslserver leaf$n$v.pem 2>&1 | tr '\n' ' ')"
    done
  done
  echo "--- AlgorithmIdentifier of the NULL variants (asn1parse)"
  $OSSL asn1parse -in leaf65_null_spki.pem | grep -A1 -E "ML-DSA|2\.16\.840\.1\.101\.3\.4\.3" | head -8
  $OSSL asn1parse -in leaf65_null_sig.pem | grep -A1 -E "ML-DSA|2\.16\.840\.1\.101\.3\.4\.3" | head -8
  $OSSL x509 -in leaf65_ku.pem -noout -ext keyUsage
  # PKCS#12 (for NSS) with the key in seed format, without a password
  for n in 44 65 87; do
    $OSSL pkcs12 -export -in leaf$n.pem -inkey leaf$n.key.pem -out leaf$n.p12 -passout pass: -name leaf$n \
      -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256 || echo "!! pkcs12 leaf$n"
  done
  $OSSL pkcs12 -export -in leafec.pem -inkey leafec.key.pem -out leafec.p12 -passout pass: -name leafec \
    -keypbe AES-256-CBC -certpbe AES-256-CBC -macalg sha256
  sha256sum *.pem | head -50 > sha256_certs.txt
  ls -l
}

p_gnutls() {
  local gv=3.8.14 nv=3.10.2 lv=1.9.1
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
    LDFLAGS="-Wl,-rpath,$I/nettle/lib -Wl,-rpath,$I/leancrypto/lib -Wl,-rpath,$I/gnutls/lib" >/dev/null
  make -s -j$J >/dev/null 2>&1 && make -s install >/dev/null 2>&1
  echo "GnuTLS $gv (tarball, sha256 $(grep gnutls "$D/sha256_gnutls.txt" | cut -c1-16)...); leancrypto v$lv; nettle $nv; configure $opts" > "$I/gnutls/VERSION"
  cat "$I/gnutls/VERSION"; "$I/gnutls/bin/gnutls-cli" --version | head -1
}

p_go() {
  rm -rf "$W/go_tls"; mkdir -p "$W/go_tls" "$I/go/bin"; cp "$HERE/go_tls/main.go" "$W/go_tls/"
  cd "$W/go_tls"; go mod init go_tls >/dev/null 2>&1
  go build -o "$I/go/bin/go_tls" .
  echo "Go $(go version | cut -d' ' -f3-), crypto/tls of the standard library" > "$I/go/VERSION"
  cat "$I/go/VERSION"
}

p_rustls() {
  # the crate registry of the pure ML-KEM build is copied (nothing is written to /tmp/tls13-pure)
  [ -d "$CARGO_HOME/registry" ] || { mkdir -p "$CARGO_HOME"; cp -r "$PURE/cache/cargo/registry" "$CARGO_HOME/"; }
  rm -rf "$W/rustls_tls"; cp -r "$HERE/rustls_tls" "$W/rustls_tls"
  [ -f "$PURE/rustls_tls/Cargo.lock" ] && cp "$PURE/rustls_tls/Cargo.lock" "$W/rustls_tls/"   # same resolution as the pure ML-KEM build
  cd "$W/rustls_tls"
  cargo build -q --release --offline -j$J
  mkdir -p "$I/rustls/bin"; cp "$CARGO_TARGET_DIR/release/rustls_tls" "$I/rustls/bin/"
  echo "rustls with aws-lc-rs: $(cargo tree -q --offline -e normal --prefix none 2>/dev/null | grep -E '^(rustls|aws-lc-rs|rustls-webpki) ' | sort -u | tr '\n' ';') $(rustc --version)" > "$I/rustls/VERSION"
  cat "$I/rustls/VERSION"
}

p_boringssl-srv() {
  # minimal server on the BoringSSL API: bssl server does not let us set the signature schemes accepted from the
  # client, and ML-DSA is not in the default verification list (ssl/extensions.cc, kVerifySignatureAlgorithms)
  local bd=$PURE/src/boringssl
  g++ -O1 -Wall -I"$bd/include" -o "$W/bin/bssl_server" "$HERE/boringssl_server.c" "$bd/build/libssl.a" "$bd/build/libcrypto.a" -lpthread
  mkdir -p "$I/boringssl"; cp "$PURE/inst/boringssl/VERSION" "$I/boringssl/VERSION"
  ls -l "$W/bin/bssl_server"
}

wolfssl_build() {  # wolfssl_build <name> <tag>
  # --enable-mldsa: ML-DSA is "default: disabled" in configure.ac
  local n=$1 tag=$2 opts="--enable-tls13 --enable-mldsa --enable-ecc --enable-curve25519 --enable-ed25519 --disable-shared --enable-static"
  [ -d "$S/$n/.git" ] || git clone -q --depth 1 --branch "$tag" https://github.com/wolfSSL/wolfssl.git "$S/$n"
  cd "$S/$n"
  [ -f configure ] || ./autogen.sh >/dev/null 2>&1
  ./configure --prefix="$I/$n" $opts >/dev/null
  make -s -j$J examples/server/server examples/client/client >/dev/null
  mkdir -p "$I/$n/bin"; cp examples/server/server examples/client/client "$I/$n/bin/"
  echo "wolfSSL $tag $(git log -1 --format='%H %ci') ($(grep -m1 'LIBWOLFSSL_VERSION_STRING' wolfssl/version.h | cut -d'"' -f2)); configure $opts" > "$I/$n/VERSION"
  cat "$I/$n/VERSION"
}
p_wolfssl() { wolfssl_build wolfssl "${WOLFSSL_TAG:-v5.9.6-stable}"; }
p_wolfssl-5.9.4() { wolfssl_build wolfssl-5.9.4 v5.9.4-stable; }

for p in "$@"; do
  echo "=== $p $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
  "p_$p"
  echo "=== done $p $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
done
