#!/usr/bin/env bash
# 32-bit ARM: stand-alone mldsa-native (portable C), Wycheproof ML-DSA verification vectors.
# Usage:  bash mldsa_native.sh > mldsa_native.log
#
# mldsa-native has no native back end for 32-bit ARM: mldsa/src/native/ has aarch64, x86_64 and rv32im (32-bit
# RISC-V), and the Keccak back end for Armv8.1-M with MVE (fips202/native/armv81m) is M-profile and is
# disabled in fips202/native/auto.h. On ARMv7-A the portable C is built.
# Two variants: with NEON available (the compiler may vectorise the C) and without NEON (VFPv3-D16).
# Verification only: there is no signing adapter for stand-alone mldsa-native (mldsa-native signing is tested
# through liboqs, which carries it).
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
. "$(dirname "$0")/common.sh"
COMMIT=187df7a6adc857319752d7af197f54ac9c14c60a   # 18-11-2026
fetch_src mldsa-native https://github.com/pq-code-package/mldsa-native.git $COMMIT || exit 2
S="$SRC/mldsa-native"
vectors
header "mldsa-native (pq-code-package/mldsa-native) commit $COMMIT, $(git -C "$S" log -1 --format=%ci)"
echo "# Interface: mldsa/mldsa_native.h (verify), three single-level builds with the default prefix"

for VAR in neon no-neon; do
    [ $VAR = neon ] && FL="$FL_NEON" || FL="$FL_NO_NEON"
    FL="$FL -std=c99"
    B="$BLD/mldsa-native-$VAR"; O="$OUT/mldsa-native-$VAR.txt"; rm -rf "$B"; mkdir -p "$B"
    echo; echo "== variant $VAR: $CC $FL; run with qemu-arm -cpu $CPU_V7"
    for P in 44 65 87; do
        $CC $FL -DMLD_CONFIG_PARAMETER_SET=$P -I"$S/mldsa" -c "$S/mldsa/mldsa_native.c" -o "$B/mld$P.o" \
          && $CC $FL -DMLD_CONFIG_PARAMETER_SET=$P -I"$S/mldsa" -c "$S/mldsa/mldsa_native_asm.S" -o "$B/mld${P}_asm.o" \
          || { echo "   mldsa-native $P does not build"; continue 2; }
    done
    echo "   instructions with q registers (NEON) in the library objects: $(neon_q "$B"/mld*.o); symbols of native back ends (aarch64, avx2, neon, mve, rv32, riscv): $(symbols "$B"/mld*.o | grep -ciE 'aarch64|avx2|neon|mve|rv32|riscv')"
    $CC $FL -static -w -DVARIANT="\"$VAR\"" -DMLDN_COMMIT="\"${COMMIT:0:12}\"" -I"$S/mldsa" -I"$HERE" \
        "$HERE/mldsa_native_adapter.c" "$B"/mld*.o -o "$B/md" 2>"$B/adapter.log" \
      || { echo "   the adapter does not build: $(grep -m3 -E 'error|undefined' "$B/adapter.log")"; continue; }
    echo "   binary: $(file -b "$B/md" | cut -d, -f1-3)"
    echo "   run of ML-DSA-65 (2 valid signatures) under qemu -d in_asm, mldsa-native functions with the most blocks:"
    trace_top $CPU_V7 "$B/md" "$VEC/mldsa_mini_65.txt" 65 'MLDSA65_' 10
    dsa $CPU_V7 "$B/md" >"$O"
    cat "$O"
    dsa_control $CPU_V7 "$B/md"
done
