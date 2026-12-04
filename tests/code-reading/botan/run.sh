#!/usr/bin/env bash
# Botan against all the Wycheproof ML-KEM vectors.
# Usage:  run.sh [working directory] [wycheproof clone] > botan.log
#
# Two builds of the same commit:
#   portable  $BOTAN_PORTABLE (default ~/pqc-build/botan-master), built beforehand with
#             --minimized-build --enable-modules=ml_kem,kyber,system_rng (no kyber_avx2: portable code only).
#             See README.md for how to prepare it.
#   avx2      fresh clone without history in <work>/botan, default build (all modules; kyber_avx2 is an internal
#             module that configure.py does not let you request in a minimized build);
#             run twice: as is (the CPU has AVX2) and with BOTAN_CLEAR_CPUID=avx2 (forces the portable path).
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; COMMON="$HERE/../common"
WORK="${1:-/tmp/code-reading}"; WY="${2:-$HOME/pqc-build/wycheproof}"
COMMIT=3a5a820fa54e259bb5f7656cbe9604fad8fa4bbd   # 19-11-2026 (after the 3.14.1 tag, 06-11-2026)
PORTABLE="${BOTAN_PORTABLE:-$HOME/pqc-build/botan-master}"; S="$WORK/botan"; V="$WORK/vectors"; mkdir -p "$WORK" "$V"

: >"$V/count.txt"
for P in 512 768 1024; do
    python3 -I "$COMMON/mlkem_full_to_text.py" "$WY/testvectors_v1" "$P" >"$V/mlkem_$P.txt" 2>>"$V/count.txt"
    python3 -I "$COMMON/mlkem_full_to_text.py" "$WY/testvectors_v1" "$P" control >"$V/control_$P.txt" 2>/dev/null
done

if [ ! -f "$S/libbotan-3.a" ]; then
    rm -rf "$S"
    git init -q "$S" && git -C "$S" remote add origin https://github.com/randombit/botan.git \
      && git -C "$S" fetch -q --depth 1 origin "$COMMIT" && git -C "$S" -c advice.detachedHead=false checkout -q FETCH_HEAD \
      || { echo "could not clone Botan"; exit 2; }
    ( cd "$S" && python3 configure.py --disable-shared-library --without-documentation --build-targets=static \
        >_configure.log 2>&1 \
      && make -j"$(nproc)" >_make.log 2>&1 ) || { echo "Botan does not build:"; tail -n 8 "$S/_configure.log" "$S/_make.log"; exit 2; }
fi

echo "# Date: $(date -u '+%d-%m-%Y %H:%M') UTC"
echo "# Machine: $(uname -sm), $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) cores"
echo "# Compiler: $(g++ --version | head -n1)"
echo "# Library: Botan (randombit/botan) commit $(git -C "$S" rev-parse HEAD), $(git -C "$S" log -1 --format=%ci)"
echo "#   portable build: $PORTABLE, commit $(git -C "$PORTABLE" rev-parse HEAD); $(grep -m1 'invoked with options' "$PORTABLE/_configure.log" | sed 's/.*options //')"
echo "#   avx2 build: $S; $(grep -m1 'invoked with options' "$S/_configure.log" | sed 's/.*options //')"
echo "#   $(grep -m1 'Configuring to build' "$S/_configure.log" | sed 's/^ *INFO: //')"
echo "# Wycheproof: C2SP/wycheproof commit $(git -C "$WY" rev-parse HEAD)"
echo "# Vectors: $(tr '\n' ' ' <"$V/count.txt")"
echo "# Interface: ML_KEM_PublicKey/ML_KEM_PrivateKey (ml_kem.h) + PK_KEM_Encryptor/PK_KEM_Decryptor (pubkey.h), KDF Raw"

build_adapter() {  # $1 = directory of the Botan build, $2 = binary
    g++ -O2 -std=c++20 -DBOTAN_COMMIT="\"$(git -C "$1" rev-parse --short=12 HEAD)\"" -I"$1/build/include/public" \
        -I"$COMMON" "$HERE/botan_adapter.cpp" "$1/libbotan-3.a" -lpthread -o "$2" 2>"$2.log" \
      || { echo "the adapter does not build:"; grep -E 'error' "$2.log" | head -n 12; return 1; }
}
run_all() {  # $1 = binary
    local B="$1"
    for P in 512 768 1024; do "$B" "$V/mlkem_$P.txt" "$P"; done
    for P in 512 768 1024; do
        echo "   negative control ML-KEM-$P (7 vectors with the result inverted; 7 discrepancies expected):" \
             "$("$B" "$V/control_$P.txt" "$P" | grep -c '^  DISCREPANCY') discrepancies," \
             "$("$B" "$V/control_$P.txt" "$P" | grep '^  DISCREPANCY' | grep -c CONTROL) of them in CONTROL vectors"
    done
}

echo; echo "== portable variant (build without kyber_avx2)"
echo "   Kyber AVX2 objects in the library: $(ar t "$PORTABLE/libbotan-3.a" | grep -c kyber_avx2)"
build_adapter "$PORTABLE" "$WORK/botan_adapter_portable" && run_all "$WORK/botan_adapter_portable"

echo; echo "== avx2 variant (build with kyber_avx2; CPU cores with AVX2: $(grep -c -w avx2 /proc/cpuinfo))"
echo "   Kyber AVX2 objects in the library: $(ar t "$S/libbotan-3.a" | grep -c kyber_avx2)"
build_adapter "$S" "$WORK/botan_adapter_avx2" && run_all "$WORK/botan_adapter_avx2"

echo; echo "== avx2 variant with BOTAN_CLEAR_CPUID=avx2 (same build, portable path forced)"
export BOTAN_CLEAR_CPUID=avx2
[ -x "$WORK/botan_adapter_avx2" ] && run_all "$WORK/botan_adapter_avx2"

if command -v gdb >/dev/null && [ -x "$WORK/botan_adapter_avx2" ]; then
    head -n 3 "$V/mlkem_768.txt" >"$WORK/three.txt"
    echo; echo "== gdb check: breakpoint at Botan::Kyber_AVX2::ntt, 3 vectors of 768"
    for E in "" avx2; do
        echo "   BOTAN_CLEAR_CPUID='$E': $(BOTAN_CLEAR_CPUID=$E gdb -q -batch -ex 'break Botan::Kyber_AVX2::ntt' -ex run \
             --args "$WORK/botan_adapter_avx2" "$WORK/three.txt" 768 2>&1 | grep -c '^Breakpoint 1,') breakpoint hit(s)"
    done
    rm -f "$WORK/three.txt"
fi
