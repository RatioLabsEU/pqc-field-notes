#!/usr/bin/env bash
# Builds the given wolfSSL release tags with --enable-intelasm and runs the PoC against each.
# Usage:  ./run.sh v5.8.0-stable v5.8.2-stable v5.8.4-stable        (Linux x86_64 with AVX2; git, autoconf, gcc, python3)
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-$HOME/wolfssl-poc-work}"; mkdir -p "$WORK"
for TAG in "$@"; do
    S="$WORK/$TAG"
    [ -d "$S/.git" ] || git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$TAG" https://github.com/wolfSSL/wolfssl.git "$S"
    if [ ! -f "$S/_inst/lib/libwolfssl.a" ]; then
        ( cd "$S" && ./autogen.sh >/dev/null 2>&1 \
          && ./configure --enable-intelasm --enable-mlkem --enable-static --disable-shared --disable-examples \
                         --disable-crypttests --prefix="$S/_inst" >/dev/null 2>&1 \
          && make -j"$(nproc)" install >/dev/null 2>&1 ) || { echo "== $TAG: build failed"; continue; }
    fi
    echo "== wolfSSL $TAG ($(git -C "$S" rev-parse --short=12 HEAD)), --enable-intelasm --enable-mlkem"
    gcc -O2 -I"$S/_inst/include" "$HERE/poc.c" "$S/_inst/lib/libwolfssl.a" -lm -lpthread -o "$S/_poc" && "$S/_poc" | python3 "$HERE/check.py"
done
