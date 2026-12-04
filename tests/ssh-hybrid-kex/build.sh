#!/usr/bin/env bash
# Builds what is needed in /tmp/d_ssh (outside the network namespace: it has to download dependencies).
# Usage: bash build.sh <step> [<step> ...]
#   steps: venv openssh libssh-ossl libssh-native dropbear dropbear-main liboqs libssh-prog keys go russh wolfssh
#          libssh2 otp
# Each step writes $I/<name>/VERSION with the exact version and commit. Builds with -j2 at most.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
D=/tmp/d_ssh; S=$D/src; I=$D/inst; G=$D/scripts
mkdir -p "$S" "$I" "$D/tmp" "$D/cache"
export TMPDIR=$D/tmp GOCACHE=$D/cache/go GOPATH=$D/cache/gopath GOMODCACHE=$D/cache/gomod \
       PIP_CACHE_DIR=$D/cache/pip XDG_CACHE_HOME=$D/cache CARGO_HOME=$D/cache/cargo \
       CARGO_TARGET_DIR=$D/cache/target CARGO_BUILD_JOBS=2 MAKEFLAGS=-j2
J=2
commit() { git -C "$S/$1" log -1 --format='%H %ci'; }

p_venv() {
  [ -x "$D/venv/bin/python" ] || python3 -m venv "$D/venv"
  "$D/venv/bin/pip" install -q --upgrade pip >/dev/null
  "$D/venv/bin/pip" install -q "cryptography==50.0.2" "asyncssh==2.24.1" "paramiko==5.1.0"
  "$D/venv/bin/pip" freeze > "$I/venv_freeze.txt"
  cat "$I/venv_freeze.txt"
}

p_openssh() {
  cd "$S/openssh" || return 1
  autoreconf -fi >/dev/null 2>&1   # the repository's configure is older than configure.ac
  ./configure --prefix="$I/openssh" --with-privsep-path="$I/openssh/empty" --without-pam --without-kerberos5 \
      --without-selinux --without-libedit >/dev/null || return 1
  make -s -j$J >/dev/null 2>&1 || { make -j1 2>&1 | tail -20; return 1; }
  make -s install-nokeys >/dev/null 2>&1 || return 1
  "$I/openssh/bin/ssh" -V 2>&1
  echo "OpenSSH portable V_10_6_P2 $(commit openssh); system OpenSSL: $(openssl version 2>/dev/null; /usr/bin/openssl version)" > "$I/openssh/VERSION"
}

libssh_build() {  # <name> <extra cmake arguments...>
  local n=$1; shift
  rm -rf "$S/libssh/build-$n"
  cmake -S "$S/libssh" -B "$S/libssh/build-$n" -DCMAKE_BUILD_TYPE=Release -DWITH_SERVER=ON -DWITH_GSSAPI=OFF \
        -DWITH_EXAMPLES=OFF -DUNIT_TESTING=OFF -DCLIENT_TESTING=OFF -DSERVER_TESTING=OFF -DWITH_ZLIB=OFF \
        -DCMAKE_INSTALL_PREFIX="$I/$n" "$@" > "$D/tmp/cmake_$n.log" 2>&1 || { tail -20 "$D/tmp/cmake_$n.log"; return 1; }
  grep -i -E 'openssl|mlkem|crypto' "$D/tmp/cmake_$n.log" | head -8
  make -s -C "$S/libssh/build-$n" -j$J >/dev/null 2>&1 || { make -C "$S/libssh/build-$n" 2>&1 | tail -20; return 1; }
  make -s -C "$S/libssh/build-$n" install >/dev/null 2>&1
  grep -E 'HAVE_OPENSSL_MLKEM|HAVE_MLKEM1024|HAVE_GCRYPT_MLKEM|HAVE_LIBCRYPTO' "$S/libssh/build-$n/config.h"
}
p_libssh-ossl() {
  # OpenSSL 3.5.8 (the one in /opt/conda): OpenSSL's ML-KEM, with ML-KEM-1024
  libssh_build libssh-ossl -DOPENSSL_ROOT_DIR=/opt/conda -DCMAKE_INSTALL_RPATH=/opt/conda/lib \
      -DCMAKE_BUILD_RPATH=/opt/conda/lib || return 1
  echo "libssh 0.12.2 $(commit libssh); OpenSSL 3.5.8 (/opt/conda)" > "$I/libssh-ossl/VERSION"
}
p_libssh-native() {
  # the system's OpenSSL 3.0.13: no ML-KEM in OpenSSL, so libssh uses its copy of libcrux (ML-KEM-768 only)
  libssh_build libssh-native -DOPENSSL_ROOT_DIR=/usr || return 1
  echo "libssh 0.12.2 $(commit libssh); system OpenSSL 3.0.13 (ML-KEM from libcrux)" > "$I/libssh-native/VERSION"
}

p_dropbear() {
  cd "$S/dropbear" || return 1
  ./configure --prefix="$I/dropbear" --disable-zlib --disable-pam --disable-lastlog --disable-utmp \
      --disable-utmpx --disable-wtmp --disable-wtmpx --disable-syslog >/dev/null || return 1
  make -s -j$J PROGRAMS="dropbear dbclient dropbearkey" >/dev/null 2>&1 || { make PROGRAMS="dropbear dbclient dropbearkey" 2>&1 | tail -20; return 1; }
  mkdir -p "$I/dropbear/bin"; cp dropbear dbclient dropbearkey "$I/dropbear/bin/"
  "$I/dropbear/bin/dropbear" -V 2>&1 | head -2
  echo "Dropbear DROPBEAR_2026.94 $(commit dropbear)" > "$I/dropbear/VERSION"
}

p_dropbear-main() {
  # Dropbear's main branch, to see whether what was found is still the same today
  [ -d "$S/dropbear-main/.git" ] || git clone -q --depth 1 https://github.com/mkj/dropbear "$S/dropbear-main" || return 1
  cd "$S/dropbear-main" || return 1
  ./configure --prefix="$I/dropbear-main" --disable-zlib --disable-pam --disable-lastlog --disable-utmp \
      --disable-utmpx --disable-wtmp --disable-wtmpx --disable-syslog >/dev/null || return 1
  make -s -j$J PROGRAMS="dropbear dbclient" >/dev/null 2>&1 || { make PROGRAMS="dropbear dbclient" 2>&1 | tail -20; return 1; }
  mkdir -p "$I/dropbear-main/bin"; cp dropbear dbclient "$I/dropbear-main/bin/"
  echo "Dropbear main branch $(git rev-parse --abbrev-ref HEAD) $(commit dropbear-main)" > "$I/dropbear-main/VERSION"
  cat "$I/dropbear-main/VERSION"
}

p_liboqs() {
  # liboqs, sntrup761 only: used by our test peer (and by AsyncSSH) for sntrup761x25519-sha512
  local t=0.16.0
  [ -d "$S/liboqs/.git" ] || git clone -q --depth 1 --branch "$t" https://github.com/open-quantum-safe/liboqs "$S/liboqs"
  cmake -S "$S/liboqs" -B "$S/liboqs/build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=ON -DOQS_BUILD_ONLY_LIB=ON \
        -DOQS_MINIMAL_BUILD="KEM_ntruprime_sntrup761" -DOQS_USE_OPENSSL=OFF -DCMAKE_INSTALL_PREFIX="$I/liboqs" >/dev/null || return 1
  make -s -C "$S/liboqs/build" -j$J >/dev/null 2>&1 && make -s -C "$S/liboqs/build" install >/dev/null 2>&1
  ls "$I/liboqs/lib"
  echo "liboqs $t $(commit liboqs)" > "$I/liboqs/VERSION"
}

p_go() {
  mkdir -p "$I/go"
  cd "$G/go_ssh" || return 1
  [ -f go.mod ] || { go mod init ssh-hybrid-kex/go_ssh >/dev/null 2>&1; }
  go get golang.org/x/crypto@v0.59.0 >/dev/null 2>&1
  go mod tidy >/dev/null 2>&1
  go build -o "$I/go/go_ssh" . || return 1
  echo "golang.org/x/crypto v0.59.0 (6c966a7517bf); $(go version)" > "$I/go/VERSION"
  grep crypto go.mod
}

p_libssh-prog() {
  # our own program on the libssh API, linked with each of the two builds
  mkdir -p "$I/bin"
  for n in libssh-ossl libssh-native; do
    gcc -O1 -Wall -I"$I/$n/include" -o "$I/bin/libssh_driver_$n" "$G/libssh_driver.c" -L"$I/$n/lib" -lssh \
        -Wl,-rpath,"$I/$n/lib" -Wl,-rpath,/opt/conda/lib || return 1
  done
  ls -l "$I/bin"
}

p_keys() {
  # host keys generated for the test (~/.ssh and the system's keys are not touched)
  mkdir -p "$D/keys"
  [ -f "$D/keys/ed25519" ] || "$I/openssh/bin/ssh-keygen" -q -t ed25519 -N '' -C ssh-hybrid-kex -f "$D/keys/ed25519"
  [ -f "$D/keys/dropbear_ed25519" ] || "$I/dropbear/bin/dropbearkey" -t ed25519 -f "$D/keys/dropbear_ed25519" >/dev/null
  ls -l "$D/keys"
}

p_russh() {
  mkdir -p "$I/russh"
  cd "$G/russh_ssh" || return 1
  PATH="$HOME/.cargo/bin:$PATH" cargo build --release -j2 2>&1 | tail -3
  cp "$CARGO_TARGET_DIR/release/russh_ssh" "$I/russh/" || return 1
  echo "russh 0.65.4 (4977b1afba88); $("$HOME/.cargo/bin/rustc" --version)" > "$I/russh/VERSION"
  grep -A1 -E '^name = "(russh|ml-kem|aws-lc-rs|curve25519-dalek|p256|p384)"$' Cargo.lock | grep -v '^--' | paste - - >> "$I/russh/VERSION"
}

p_wolfssh() {
  # wolfSSL v5.9.4-stable with ML-KEM and wolfSSH v1.6.0-stable (example programs echoserver and client)
  [ -d "$S/wolfssl/.git" ] || git clone -q --depth 1 --branch v5.9.4-stable https://github.com/wolfSSL/wolfssl "$S/wolfssl"
  cd "$S/wolfssl" || return 1
  [ -x configure ] || ./autogen.sh >/dev/null 2>&1
  ./configure --prefix="$I/wolfssl" --enable-wolfssh --enable-mlkem --enable-curve25519 --enable-ed25519 \
      --enable-ecc --enable-sha3 --disable-examples --disable-crypttests --disable-benchmark >/dev/null || return 1
  make -s -j$J >/dev/null 2>&1 && make -s install >/dev/null 2>&1 || { make 2>&1 | tail -20; return 1; }
  cd "$S/wolfssh" || return 1
  ./autogen.sh >/dev/null 2>&1
  ./configure --prefix="$I/wolfssh" --with-wolfssl="$I/wolfssl" LDFLAGS="-Wl,-rpath,$I/wolfssl/lib" >/dev/null || return 1
  make -s -j$J >/dev/null 2>&1 || { make 2>&1 | tail -20; return 1; }
  mkdir -p "$I/wolfssh/bin"
  for p in examples/echoserver/echoserver examples/client/client; do
    [ -x "$p" ] && cp "$p" "$I/wolfssh/bin/" ; [ -x "$(dirname $p)/.libs/$(basename $p)" ] && cp "$(dirname $p)/.libs/$(basename $p)" "$I/wolfssh/bin/"
  done
  cp -r src/.libs "$I/wolfssh/lib" 2>/dev/null; cp -r keys "$I/wolfssh/keys"
  ls -l "$I/wolfssh/bin"
  echo "wolfSSH v1.6.0-stable $(commit wolfssh); wolfSSL v5.9.4-stable $(commit wolfssl)" > "$I/wolfssh/VERSION"
}

p_libssh2() {
  # libssh2: the latest release (1.11.1) has no hybrid method; the main branch does (client only)
  [ -d "$S/libssh2-main/.git" ] || git clone -q --depth 1 https://github.com/libssh2/libssh2 "$S/libssh2-main" || return 1
  cmake -S "$S/libssh2-main" -B "$S/libssh2-main/build" -DCMAKE_BUILD_TYPE=Release -DCRYPTO_BACKEND=OpenSSL \
        -DOPENSSL_ROOT_DIR=/opt/conda -DBUILD_EXAMPLES=OFF -DBUILD_TESTING=OFF -DBUILD_SHARED_LIBS=ON \
        -DENABLE_ZLIB_COMPRESSION=OFF -DCMAKE_INSTALL_PREFIX="$I/libssh2" -DCMAKE_INSTALL_RPATH=/opt/conda/lib \
        > "$D/tmp/cmake_libssh2.log" 2>&1 || { tail -20 "$D/tmp/cmake_libssh2.log"; return 1; }
  make -s -C "$S/libssh2-main/build" -j$J >/dev/null 2>&1 && make -s -C "$S/libssh2-main/build" install >/dev/null 2>&1 || return 1
  mkdir -p "$I/bin"
  gcc -O1 -Wall -I"$I/libssh2/include" -o "$I/bin/libssh2_driver" "$G/libssh2_driver.c" -L"$I/libssh2/lib" -lssh2 \
      -Wl,-rpath,"$I/libssh2/lib" -Wl,-rpath,/opt/conda/lib || return 1
  echo "libssh2 main branch $(git -C "$S/libssh2-main" rev-parse --abbrev-ref HEAD) $(commit libssh2-main); OpenSSL 3.5.8 (/opt/conda)" > "$I/libssh2/VERSION"
  cat "$I/libssh2/VERSION"
}

p_otp() {
  # Erlang/OTP 29.1.3 (ssh application), with the OpenSSL 3.5.8 in /opt/conda so that crypto has ML-KEM
  rm -rf "$S/otp"   # a partial copy from an earlier source search is not enough to build
  git clone -q --depth 1 --branch OTP-29.1.3 https://github.com/erlang/otp "$S/otp" || return 1
  cd "$S/otp" || return 1
  export ERL_TOP="$S/otp"
  ./configure --prefix="$I/otp" --with-ssl=/opt/conda --with-ssl-rpath=/opt/conda/lib \
      --without-javac --without-wx --without-odbc --without-debugger --without-observer --without-et --without-megaco \
      --without-diameter --without-eldap --without-ftp --without-tftp --without-snmp --without-mnesia --without-termcap \
      --without-jinterface --without-common_test --without-reltool --without-dialyzer --without-typer \
      --without-edoc --without-erl_docgen --without-eunit --without-os_mon --without-xmerl \
      --without-inets \
      > "$D/tmp/otp_configure.log" 2>&1 || { tail -30 "$D/tmp/otp_configure.log"; return 1; }
  grep -i -E 'crypto|ssl|not be built|disabled' "$D/tmp/otp_configure.log" | tail -15
  make -j$J > "$D/tmp/otp_make.log" 2>&1 || { tail -30 "$D/tmp/otp_make.log"; return 1; }
  make install > "$D/tmp/otp_install.log" 2>&1 || { tail -20 "$D/tmp/otp_install.log"; return 1; }
  "$I/otp/bin/erl" -noshell -eval 'io:format("~p~n~p~n",[crypto:info_lib(), ssh:default_algorithms()]), halt().' | head -20
  echo "Erlang/OTP 29.1.3 $(commit otp); OpenSSL 3.5.8 (/opt/conda)" > "$I/otp/VERSION"
}

for step in "$@"; do
  echo "=== $step $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
  "p_$step"; echo "=== done $step (code $?) $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
done
