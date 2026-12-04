#!/usr/bin/env bash
# HQC and Classic McEliece, reference against AVX2: builds liboqs (ref and AVX2), PQClean (clean and avx2) and the
# harnesses. Runs on an x86_64 machine with AVX2. Everything goes to $W (default /tmp/hqc_mceliece).
# The sources in this directory must be copied to $W/hqc-mceliece.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -euo pipefail
W=${W:-/tmp/hqc_mceliece}
V=$W/hqc-mceliece
J=${J:-2}
cd "$W"

# ---------------------------------------------------------------- clones
[ -d liboqs-main ] || git clone -q --depth 1 https://github.com/open-quantum-safe/liboqs.git liboqs-main
[ -d pqclean ] || git clone -q --depth 1 https://github.com/PQClean/PQClean.git pqclean

# ---------------------------------------------------------------- liboqs
# HQC is enabled by default; Classic McEliece is disabled by default on the main branch
# (docs/algorithms/kem/classic_mceliece.md) and has to be requested with OQS_ENABLE_KEM_CLASSIC_MCELIECE=ON.
ALGS="KEM_hqc_1;KEM_hqc_3;KEM_hqc_5"
for p in 348864 348864f 460896 460896f 6688128 6688128f 6960119 6960119f 8192128 8192128f; do
  ALGS="$ALGS;KEM_classic_mceliece_$p"
done
COMMON=(-DCMAKE_BUILD_TYPE=Release -DOQS_USE_OPENSSL=OFF -DOQS_ENABLE_KEM_CLASSIC_MCELIECE=ON
       "-DOQS_MINIMAL_BUILD=$ALGS" -DOQS_BUILD_ONLY_LIB=OFF)
# ref: no distribution build and a generic target -> no x86_64/avx2 variant is built
cmake -S liboqs-main -B build-ref -DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic "${COMMON[@]}" > /dev/null
# avx2: distribution build -> ref and AVX2 are built and the choice is made at run time from the CPU
cmake -S liboqs-main -B build-avx2 -DOQS_DIST_BUILD=ON "${COMMON[@]}" > /dev/null
make -s -C build-ref -j"$J" oqs kat_kem
make -s -C build-avx2 -j"$J" oqs kat_kem

# ref library with all its defined global symbols renamed to REF_<symbol>
nm -g --defined-only build-ref/lib/liboqs.a 2>/dev/null | awk 'NF==3 {print $3" REF_"$3}' | sort -u > "$W/ref_symbols.map"
objcopy --redefine-syms="$W/ref_symbols.map" build-ref/lib/liboqs.a "$W/liboqs_ref_prefixed.a"

gcc -O2 -g -Wall -Wextra -I build-avx2/include -I "$V" \
    "$V/harness.c" "$V/backend_liboqs.c" \
    build-avx2/lib/liboqs.a "$W/liboqs_ref_prefixed.a" -lpthread -o "$W/hqcmce_liboqs"
gcc -O2 -g -Wall -Wextra -I build-avx2/include -I "$V" \
    "$V/harness.c" "$V/check_padding.c" \
    build-avx2/lib/liboqs.a "$W/liboqs_ref_prefixed.a" -lpthread -o "$W/check_padding"

# ---------------------------------------------------------------- PQClean
PQ=$W/pqclean
MCE="mceliece348864 mceliece348864f mceliece460896 mceliece460896f mceliece6688128 mceliece6688128f mceliece6960119 mceliece6960119f mceliece8192128 mceliece8192128f"
LIBS=()
for s in $MCE; do
  for i in clean avx2; do
    make -s -C "$PQ/crypto_kem/$s/$i" -j"$J"
    LIBS+=("$PQ/crypto_kem/$s/$i/lib${s}_$i.a")
  done
done
gcc -O2 -g -Wall -Wextra -I "$PQ" -I "$PQ/common" -I "$V" \
    "$V/harness.c" "$V/backend_pqclean.c" "$PQ/common/fips202.c" \
    "${LIBS[@]}" -o "$W/hqcmce_pqclean"

# Official PQClean KAT (first vector, hash in META.yml), with its own test Makefile
mkdir -p "$W/pqbin"
for s in $MCE; do
  for i in clean avx2; do
    make -s -C "$PQ/test" nistkat TYPE=kem SCHEME=$s IMPLEMENTATION=$i KAT_RNG=nist DEST_DIR="$W/pqbin"
  done
done
for s in hqc-128 hqc-192 hqc-256; do
  make -s -C "$PQ/crypto_kem/$s/clean" -j"$J"
  make -s -C "$PQ/test" nistkat TYPE=kem SCHEME=$s IMPLEMENTATION=clean KAT_RNG=hqc DEST_DIR="$W/pqbin"
done

# 10-vector KAT in liboqs format for PQClean's Classic McEliece
for s in $MCE; do
  for i in clean avx2; do
    NS=PQCLEAN_$(echo "$s" | tr a-z A-Z)_$(echo "$i" | tr a-z A-Z)
    gcc -O2 -I "$PQ/common" -I "$PQ/crypto_kem/$s/$i" -DPQCLEAN_NAMESPACE="$NS" \
        "$V/kat_all_pqclean.c" "$PQ/test/common/nistkatrng.c" "$PQ/common/aes.c" "$PQ/common/fips202.c" \
        "$PQ/crypto_kem/$s/$i/lib${s}_$i.a" -o "$W/pqbin/kat_all_${s}_$i"
  done
done
echo "build finished"
