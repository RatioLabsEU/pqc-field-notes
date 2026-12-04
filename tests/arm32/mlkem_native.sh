#!/usr/bin/env bash
# 32-bit ARM: stand-alone mlkem-native (portable C), with all the Wycheproof ML-KEM vectors.
# Usage:  bash mlkem_native.sh > mlkem_native.log
#
# mlkem-native has no native back end for 32-bit ARM: mlkem/src/native/ has aarch64, x86_64, riscv64 and ppc64le,
# and the Keccak back end for Armv8.1-M with MVE (mlkem/src/fips202/native/armv81m) is M-profile and disabled
# in fips202/native/auto.h. On ARMv7-A the portable C is built, which on 32 bits has no __int128.
# Two variants: with NEON available (the compiler may vectorise the C) and without NEON (VFPv3-D16).
# Adapter: mlkem_native_adapter.c, the same as in the x86_64 test (tests/code-reading/mlkem-native), unchanged.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
. "$(dirname "$0")/common.sh"
COMMIT=ba17fd668ccc825e7ea36fea5b71b7a24819f6fd   # 19-11-2026
fetch_src mlkem-native https://github.com/pq-code-package/mlkem-native.git $COMMIT || exit 2
S="$SRC/mlkem-native"
vectors
header "mlkem-native (pq-code-package/mlkem-native) commit $COMMIT, $(git -C "$S" log -1 --format=%ci)"
echo "# Interface: mlkem/mlkem_native.h (keypair_derand, enc_derand, dec, check_pk, check_sk), three single-level builds"

for VAR in neon no-neon; do
    [ $VAR = neon ] && FL="$FL_NEON" || FL="$FL_NO_NEON"
    FL="$FL -std=c99"
    B="$BLD/mlkem-native-$VAR"; O="$OUT/mlkem-native-$VAR.txt"; rm -rf "$B"; mkdir -p "$B"
    echo; echo "== variant $VAR: $CC $FL; run with qemu-arm -cpu $CPU_V7"
    echo "   compiler macros: $(echo | $CC $FL -dM -E - | grep -oE '__ARM_ARCH [0-9]+|__ARM_NEON 1|__ARM_FEATURE_MVE[^ ]*|__SIZEOF_INT128__|__thumb2__ 1|__ARM_ARCH_PROFILE [0-9]+' | tr '\n' ' ')"
    for P in 512 768 1024; do
        $CC $FL -DMLK_CONFIG_PARAMETER_SET=$P -I"$S/mlkem" -c "$S/mlkem/mlkem_native.c" -o "$B/mlk$P.o" \
          && $CC $FL -DMLK_CONFIG_PARAMETER_SET=$P -I"$S/mlkem" -c "$S/mlkem/mlkem_native_asm.S" -o "$B/mlk${P}_asm.o" \
          || { echo "   mlkem-native $P does not build"; continue 2; }
    done
    echo "   instructions with q registers (NEON) in the library objects: $(neon_q "$B"/mlk*.o); symbols of native back ends (aarch64, avx2, neon, mve, rv64, ppc): $(symbols "$B"/mlk*.o | grep -ciE 'aarch64|avx2|neon|mve|rv64|ppc')"
    $CC $FL -static -DVARIANT="\"$VAR\"" -DMLKN_COMMIT="\"${COMMIT:0:12}\"" -I"$S/mlkem" -I"$HERE" \
        "$HERE/mlkem_native_adapter.c" "$B"/mlk*.o -o "$B/mk" 2>"$B/adapter.log" \
      || { echo "   the adapter does not build: $(grep -m3 -E 'error|undefined' "$B/adapter.log")"; continue; }
    echo "   binary: $(file -b "$B/mk" | cut -d, -f1-3)"
    echo "   run of ML-KEM-768 (1 vector of each file) under qemu -d in_asm, mlkem-native functions with the most blocks:"
    trace_top $CPU_V7 "$B/mk" "$VEC/mlkem_mini_768.txt" 768 'MLKEM768_' 10
    kem $CPU_V7 "$B/mk" >"$O"
    cat "$O"
    kem_control $CPU_V7 "$B/mk"
done
