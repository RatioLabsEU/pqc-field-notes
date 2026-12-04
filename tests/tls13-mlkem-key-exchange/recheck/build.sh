#!/usr/bin/env bash
# Independent re-check · clones and builds what it needs in /tmp/tls13-recheck (independent of ../hybrid/build.sh).
# Usage: bash build.sh <step> [<step> ...]
#   steps: venv openssl-master openssl-3.6 openssl-3.5 boringssl
# Writes $B/inst/<name>/VERSION with the exact commit.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -euo pipefail
B=/tmp/tls13-recheck
S=$B/src; I=$B/inst
mkdir -p "$S" "$I" "$B/tmp" "$B/cache"
export TMPDIR=$B/tmp GOCACHE=$B/cache/go GOPATH=$B/cache/gopath GOMODCACHE=$B/cache/gomod \
       PIP_CACHE_DIR=$B/cache/pip XDG_CACHE_HOME=$B/cache
J=2

clone() {  # clone <url> <dir> [<branch|tag>]
  local url=$1 dir=$2 ref=${3:-}
  [ -d "$S/$dir/.git" ] && return 0
  if [ -n "$ref" ]; then git clone -q --depth 1 --branch "$ref" "$url" "$S/$dir"
  else git clone -q --depth 1 "$url" "$S/$dir"; fi
}
commit() { git -C "$S/$1" log -1 --format='%H %ci'; }
latest() {  # latest <url> <pattern>: the highest tag (no alphas or betas)
  git ls-remote --tags "$1" "refs/tags/$2" | grep -v '\^{}' | awk -F/ '{print $3}' | grep -v -E 'alpha|beta|rc' | sort -V | tail -1
}

p_venv() {
  [ -x "$B/venv/bin/python" ] || python3 -m venv "$B/venv"
  "$B/venv/bin/pip" install -q --upgrade pip >/dev/null
  "$B/venv/bin/pip" install -q cryptography kyber-py
  "$B/venv/bin/pip" freeze > "$I/venv_freeze.txt"
  cat "$I/venv_freeze.txt"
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

for p in "$@"; do
  echo "=== $p $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
  "p_$p"
  echo "=== done $p $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
done
