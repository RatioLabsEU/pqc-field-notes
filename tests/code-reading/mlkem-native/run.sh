#!/usr/bin/env bash
# Stand-alone mlkem-native against all the Wycheproof ML-KEM vectors, in portable C and with the native x86_64 back end.
# Usage:  run.sh [working directory] [wycheproof clone] > mlkem_native.log
# Clones mlkem-native without history into <work>/mlkem-native and builds in <work>/mlkem-native-build-*.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; COMMON="$HERE/../common"
WORK="${1:-/tmp/code-reading}"; WY="${2:-$HOME/pqc-build/wycheproof}"
COMMIT=ba17fd668ccc825e7ea36fea5b71b7a24819f6fd   # 19-11-2026 (newer than the last release, v2.0.0)
S="$WORK/mlkem-native"; V="$WORK/vectors"; mkdir -p "$WORK" "$V"

if [ ! -f "$S/mlkem/mlkem_native.h" ]; then
    git init -q "$S" && git -C "$S" remote add origin https://github.com/pq-code-package/mlkem-native.git \
      && git -C "$S" fetch -q --depth 1 origin "$COMMIT" && git -C "$S" -c advice.detachedHead=false checkout -q FETCH_HEAD \
      || { echo "could not clone mlkem-native"; exit 2; }
fi
: >"$V/count.txt"
for P in 512 768 1024; do
    python3 -I "$COMMON/mlkem_full_to_text.py" "$WY/testvectors_v1" "$P" >"$V/mlkem_$P.txt" 2>>"$V/count.txt"
    python3 -I "$COMMON/mlkem_full_to_text.py" "$WY/testvectors_v1" "$P" control >"$V/control_$P.txt" 2>/dev/null
done

echo "# Date: $(date -u '+%d-%m-%Y %H:%M') UTC"
echo "# Machine: $(uname -sm), $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) cores"
echo "# Compiler: $(gcc --version | head -n1)"
echo "# Library: mlkem-native (pq-code-package/mlkem-native) commit $(git -C "$S" rev-parse HEAD), $(git -C "$S" log -1 --format=%ci)"
echo "# Wycheproof: C2SP/wycheproof commit $(git -C "$WY" rev-parse HEAD)"
echo "# Vectors: $(tail -n 3 "$V/count.txt" | tr '\n' ' ')"
echo "# Interface: mlkem/mlkem_native.h (keypair_derand, enc_derand, dec, check_pk, check_sk), three single-level builds"

for VAR in c native; do
    B="$WORK/mlkem-native-build-$VAR"; rm -rf "$B"; mkdir -p "$B"
    FL="-O2 -std=c99"
    [ "$VAR" = native ] && FL="$FL -mavx2 -mbmi2 -DMLK_CONFIG_USE_NATIVE_BACKEND_ARITH -DMLK_CONFIG_USE_NATIVE_BACKEND_FIPS202"
    echo; echo "== variant $VAR: gcc $FL"
    for P in 512 768 1024; do
        gcc $FL -DMLK_CONFIG_PARAMETER_SET=$P -I"$S/mlkem" -c "$S/mlkem/mlkem_native.c" -o "$B/mlk$P.o" \
          && gcc $FL -DMLK_CONFIG_PARAMETER_SET=$P -I"$S/mlkem" -c "$S/mlkem/mlkem_native_asm.S" -o "$B/mlk${P}_asm.o" \
          || { echo "mlkem-native $P does not build ($VAR)"; continue 2; }
    done
    echo "   symbols of the native x86_64 back end in the objects: $(nm "$B"/mlk*.o 2>/dev/null | grep -ci avx2)"
    gcc $FL -DVARIANT="\"$VAR\"" -DMLKN_COMMIT="\"$(git -C "$S" rev-parse --short=12 HEAD)\"" -I"$S/mlkem" -I"$COMMON" \
        "$HERE/mlkem_native_adapter.c" "$B"/mlk*.o -o "$B/mk" 2>"$B/adapter.log" \
      || { echo "the adapter does not build:"; head -n 20 "$B/adapter.log"; continue; }
    if [ "$VAR" = native ] && command -v gdb >/dev/null; then
        head -n 3 "$V/mlkem_768.txt" >"$B/three.txt"
        echo "   gdb check (breakpoint at PQCP_MLKEM_NATIVE_MLKEM768_ntt_avx2_asm, 3 vectors of 768):" \
             "$(gdb -q -batch -ex 'break PQCP_MLKEM_NATIVE_MLKEM768_ntt_avx2_asm' -ex run --args "$B/mk" "$B/three.txt" 768 2>&1 \
                | grep -c '^Breakpoint 1,') breakpoint hit(s)"
    fi
    for P in 512 768 1024; do "$B/mk" "$V/mlkem_$P.txt" "$P"; done
    for P in 512 768 1024; do
        echo "   negative control ML-KEM-$P (7 vectors with the result inverted; 7 discrepancies expected):" \
             "$("$B/mk" "$V/control_$P.txt" "$P" | grep -c '^  DISCREPANCY') discrepancies," \
             "$("$B/mk" "$V/control_$P.txt" "$P" | grep '^  DISCREPANCY' | grep -c CONTROL) of them in CONTROL vectors"
    done
done
