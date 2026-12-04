#!/usr/bin/env bash
# 32-bit ARM: liboqs 0.16.0, with all the ML-KEM and ML-DSA vectors (verification and signing).
# Usage:  bash liboqs.sh > liboqs.log
#
# On 32-bit ARM (ARCH_ARM32v7) liboqs builds no optimised variant of ML-KEM or ML-DSA: the mlkem-native and
# mldsa-native ones are only for x86_64 and aarch64 (.CMake/alg_support.cmake), and SHA-3 goes through XKCP
# "plain-64bits" in C. That portable C is tested, with NEON available and without NEON, built with liboqs's own
# cross-compilation file (.CMake/toolchain_armhf.cmake) and a minimal build of the six parameter sets.
# x86_64 reference run: the same commit built with the native gcc and OQS_OPT_TARGET=generic (the same C, no AVX2),
# with the same vector files, to tell whether a discrepancy is specific to 32 bits or general.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
. "$(dirname "$0")/common.sh"
COMMIT=f822b059350af22adad99ef6b09a18819bcd49ed   # 19-11-2026 (0.16.0)
fetch_src liboqs https://github.com/open-quantum-safe/liboqs.git $COMMIT || exit 2
S="$SRC/liboqs"
vectors
header "liboqs (open-quantum-safe/liboqs) commit $COMMIT, $(git -C "$S" log -1 --format=%ci)"
echo "# Interface: oqs/kem.h (keypair_derand, encaps_derand, decaps), oqs/sig.h (verify_with_ctx_str, sign_with_ctx_str)"
MINIMAL="SIG_ml_dsa_44;SIG_ml_dsa_65;SIG_ml_dsa_87;KEM_ml_kem_512;KEM_ml_kem_768;KEM_ml_kem_1024"

for VAR in neon no-neon x86_64; do
    case $VAR in
        neon)     FL="$FL_NEON"; XCC=$CC; CPU=$CPU_V7; ST=-static
                  CM=(-DCMAKE_TOOLCHAIN_FILE="$S/.CMake/toolchain_armhf.cmake" -DOQS_DIST_BUILD=ON) ;;
        no-neon)  FL="$FL_NO_NEON"; XCC=$CC; CPU=$CPU_V7; ST=-static
                  CM=(-DCMAKE_TOOLCHAIN_FILE="$S/.CMake/toolchain_armhf.cmake" -DOQS_DIST_BUILD=ON) ;;
        x86_64)   FL="-O2"; XCC=gcc; CPU=native; ST=
                  CM=(-DOQS_DIST_BUILD=OFF -DOQS_OPT_TARGET=generic) ;;
    esac
    B="$BLD/liboqs-$VAR"; O="$OUT/liboqs-$VAR.txt"
    echo; echo "== variant $VAR: cmake ${CM[*]} CMAKE_C_FLAGS=\"$FL\", Release; $( [ $CPU = native ] && echo 'run on x86_64 without emulation (reference run)' || echo "run with qemu-arm -cpu $CPU")"
    if [ ! -f "$B/lib/liboqs.a" ]; then
        rm -rf "$B"
        cmake -S "$S" -B "$B" "${CM[@]}" -DCMAKE_C_FLAGS="$FL" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF \
            -DOQS_USE_OPENSSL=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_MINIMAL_BUILD="$MINIMAL" \
            >"$BLD/liboqs-$VAR-cmake.log" 2>&1 && cmake --build "$B" -j2 >"$BLD/liboqs-$VAR-make.log" 2>&1 \
          || { echo "   does not build: $(grep -m3 -i error "$BLD/liboqs-$VAR-cmake.log" "$BLD/liboqs-$VAR-make.log" | cut -c1-240)"; continue; }
    fi
    echo "   variants built (oqsconfig.h): $(grep -oE 'OQS_ENABLE_(KEM|SIG)_ml_[a-z]+_[0-9]+[a-z0-9_]* 1' "$B/include/oqs/oqsconfig.h" | sed 's/OQS_ENABLE_//; s/ 1//' | tr '\n' ' ')"
    FL2="$FL $ST -w -DLIBOQS_COMMIT=\"${COMMIT:0:12}\" -DVARIANT=\"$VAR\" -I$B/include"
    $XCC $FL2 -I"$HERE" "$HERE/mlkem_liboqs.c" "$B/lib/liboqs.a" -lm -lpthread -o "$B/mk" 2>"$B/mk.log" \
      && $XCC $FL2 -I"$HERE" "$HERE/mldsa_liboqs.c" "$B/lib/liboqs.a" -lm -lpthread -o "$B/md" 2>"$B/md.log" \
      && $XCC $FL2 -I"$HERE" "$HERE/sign_liboqs.c" "$B/lib/liboqs.a" -lm -lpthread -o "$B/mf" 2>"$B/mf.log" \
      || { echo "   the adapters do not build: $(cat "$B"/m?.log | grep -m3 -E 'error|undefined' | cut -c1-240)"; continue; }
    echo "   binary: $(file -b "$B/mk" | cut -d, -f1-3)"
    if [ $CPU != native ]; then
        echo "   instructions with q registers (NEON) in liboqs.a: $(neon_q "$B/lib/liboqs.a"); liboqs symbols with aarch64/avx2/x86_64 in the binary: $(symbols "$B/mk" | grep -iE 'aarch64|avx2|x86_64' | grep -vc '^__')"
        echo "   run of ML-KEM-768 (1 vector of each file) under qemu -d in_asm, functions with the most blocks:"
        trace_top $CPU "$B/mk" "$VEC/mlkem_mini_768.txt" 768 '768|Keccak|OQS_KEM' 10
        echo "   run of ML-DSA-65 (2 valid signatures) under qemu -d in_asm, functions with the most blocks:"
        trace_top $CPU "$B/md" "$VEC/mldsa_mini_65.txt" 65 '65|Keccak|OQS_SIG' 10
    fi
    { kem $CPU "$B/mk"; dsa $CPU "$B/md"; sign $CPU "$B/mf" "$VAR"; } >"$O"
    cat "$O"
    kem_control $CPU "$B/mk"
    dsa_control $CPU "$B/md"
    sign_control $CPU "$B/mf" "$VAR"
done

echo; echo "== discrepancies, 32-bit ARM against the x86_64 reference run (same DISCREPANCY lines)"
for VAR in neon no-neon; do
    a="$OUT/liboqs-$VAR.txt"; x="$OUT/liboqs-x86_64.txt"
    [ -f "$a" ] && [ -f "$x" ] || { echo "   $VAR: one of the two outputs is missing"; continue; }
    echo "   $VAR: $(discrepancies "$a" | wc -l) discrepancies on ARM, $(discrepancies "$x" | wc -l) on x86_64; different between them: $(diff <(discrepancies "$a") <(discrepancies "$x") | grep -c '^[<>]')"
done
