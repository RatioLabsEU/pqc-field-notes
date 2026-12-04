#!/usr/bin/env bash
# 32-bit ARM: wolfSSL with its AArch32 assembly (armv8-32-*.S), its Thumb-2 assembly (thumb2-*.S) and in plain C;
# all the Wycheproof ML-KEM and ML-DSA vectors (verification and signing).
# Usage:  bash wolfssl.sh [variants...] > wolfssl.log
#   variants: armv7a armv8-32 armv6 armv4 thumb2 thumb2-7m armv7a-inline thumb2-inline c   (default: all)
#
# What wolfSSL's configure chooses depending on --host (configure.ac, "ARM Assembly"):
#   armv7a-*   -march=armv7-a -mfpu=neon -marm, WOLFSSL_ARM_ARCH=7: ML-KEM mlkem_arm32_* (ARCH >= 7 branch, with
#              DSP instructions and movt), ML-DSA mldsa_*_neon, SHA-3 with NEON (BlockSha3 and sha3_blocksx3_neon).
#   arm-*      -march=armv8-a -mfpu=crypto-neon-fp-armv8 -marm, without WOLFSSL_ARM_ARCH: ML-KEM mlkem_arm32_* through
#              the branch without WOLFSSL_ARM_ARCH (mul and sbfx, no DSP), ML-DSA and SHA-3 with NEON. It is the one in
#              wolfSSL's CI ("armhf-crypto"). Run with -cpu max (it needs ARMv8 in AArch32).
#   armv6-*    -march=armv6, WOLFSSL_ARM_ARCH=6, WOLFSSL_ARMASM_NO_NEON: ML-KEM mlkem_arm32_* (ARCH 6 branch),
#              SHA-3 in assembly without NEON, ML-DSA in C.
#   armv4-*    -march=armv4, WOLFSSL_ARM_ARCH=4, no NEON: ML-KEM mlkem_arm32_* through the < 6 branch (mul, lsl/asr).
#   armv7m-*   WOLFSSL_ARMASM_THUMB2, -march=armv7-r: ML-KEM mlkem_thumb2_*, SHA-3 Thumb-2, ML-DSA in C. It is the
#              code for Cortex-M; configure builds it for ARMv7-R because qemu does not run ARMv7-M in user mode.
#              Here -march=armv7-a -mthumb is added (gcc takes the last -march): ld does not link R-profile objects
#              with the armhf glibc, which is A-profile ("conflicting architecture profiles R/A"). The .S files have no
#              .arch or .cpu directives, only .thumb: they are the same Thumb-2 instructions, assembled for ARMv7-A,
#              and they run on an emulated ARMv7-A in Thumb state.
#   thumb2-7m  the same with CPPFLAGS=-DWOLFSSL_ARM_ARCH_7M: the branch of thumb2-mlkem-asm.S for cores without the DSP
#              extension (Cortex-M3; settings.h picks it on its own in M profile without __ARM_FEATURE_DSP): SBFX, MUL,
#              MLA and BFI instead of SMULBB, SMLABB and SADD16. They are Thumb-2 instructions that ARMv7-A also has.
#   c          --host=arm-linux-gnueabihf without --enable-armasm: everything in C (compiler defaults:
#              ARMv7-A, Thumb-2, VFPv3-D16, no NEON).
#   armv7a-inline, thumb2-inline   --enable-armasm=inline: instead of the .S files, their C twins with inline
#              assembly are built (armv8-32-*-asm_c.c, thumb2-*-asm_c.c), which configure chooses for FIPS.
# The armv6, armv4 and thumb2 variants also run on an emulated cortex-a15: Ubuntu's armhf glibc is built for ARMv7
# (Thumb-2) and does not run on an ARMv6 or an ARMv4.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
. "$(dirname "$0")/common.sh"
COMMIT=f10bbcc7a15e4e4b3eeaabb8a8c1b30a128bed58   # 19-11-2026
C12=${COMMIT:0:12}
[ $# -gt 0 ] || set -- armv7a armv8-32 armv6 armv4 thumb2 thumb2-7m armv7a-inline thumb2-inline c
fetch_src wolfssl https://github.com/wolfSSL/wolfssl.git $COMMIT || exit 2
S="$SRC/wolfssl"
[ -x "$S/configure" ] || ( cd "$S" && ./autogen.sh >"$S/_autogen.log" 2>&1 ) || { echo "autogen fails"; exit 2; }
vectors
header "wolfSSL (wolfSSL/wolfssl) commit $COMMIT, $(git -C "$S" log -1 --format=%ci)"
echo "# Common configure: --enable-cryptonly --enable-mlkem --enable-mldsa --enable-static --disable-shared --disable-examples --disable-crypttests"

for VAR in "$@"; do
    EXTRA=; FX=
    case $VAR in
        armv7a)   HOST=armv7a-linux-gnueabihf; ASM=--enable-armasm; CPU=$CPU_V7 ;;
        armv8-32) HOST=arm-linux-gnueabihf;    ASM=--enable-armasm; CPU=max ;;
        armv6)    HOST=armv6-linux-gnueabihf;  ASM=--enable-armasm; CPU=$CPU_V7; FX="-marm -mfpu=vfp" ;;
        armv4)    HOST=armv4-linux-gnueabihf;  ASM=--enable-armasm; CPU=$CPU_V7; FX="-marm -mfpu=vfp" ;;
        thumb2)   HOST=armv7m-linux-gnueabihf; ASM=--enable-armasm; CPU=$CPU_V7; FX="-march=armv7-a -mthumb -mfpu=vfpv3-d16" ;;
        thumb2-7m) HOST=armv7m-linux-gnueabihf; ASM=--enable-armasm; CPU=$CPU_V7; FX="-march=armv7-a -mthumb -mfpu=vfpv3-d16"; EXTRA=-DWOLFSSL_ARM_ARCH_7M ;;
        armv7a-inline) HOST=armv7a-linux-gnueabihf; ASM=--enable-armasm=inline; CPU=$CPU_V7 ;;
        thumb2-inline) HOST=armv7m-linux-gnueabihf; ASM=--enable-armasm=inline; CPU=$CPU_V7; FX="-march=armv7-a -mthumb -mfpu=vfpv3-d16" ;;
        c)        HOST=arm-linux-gnueabihf;    ASM=;                CPU=$CPU_V7 ;;
        *) echo "unknown variant: $VAR"; continue ;;
    esac
    B="$BLD/wolfssl-$VAR"; I="$B/_inst"; O="$OUT/wolfssl-$VAR.txt"
    # With the armhf compiler (hard float), -march=armv6, armv4 and armv7-r come without an FPU and gcc refuses; one is
    # given (VFPv2 or VFPv3-D16) through CFLAGS and CCASFLAGS, not CPPFLAGS: if CPPFLAGS carries -mfpu, configure does
    # not add its own ARM options. ARMv6 and ARMv4 also go in ARM state (-marm): Thumb-1 does not support that ABI.
    ARGS=(); [ -n "$FX" ] && ARGS=("CFLAGS=-O2 $FX" "CCASFLAGS=$FX"); [ -n "$EXTRA" ] && ARGS+=("CPPFLAGS=$EXTRA")
    echo; echo "== variant $VAR: configure --host=$HOST $ASM ${ARGS[*]}; run with qemu-arm -cpu $CPU"
    if [ ! -f "$I/lib/libwolfssl.a" ]; then
        rm -rf "$B"; mkdir -p "$B"
        ( cd "$B" && "$S/configure" --host=$HOST $ASM --enable-cryptonly --enable-mlkem --enable-mldsa --enable-static \
              --disable-shared --disable-examples --disable-crypttests --prefix="$I" CC=$CC AR=arm-linux-gnueabihf-ar \
              RANLIB=arm-linux-gnueabihf-ranlib "${ARGS[@]}" >_configure.log 2>&1 && make -j2 >_make.log 2>&1 && make install >_install.log 2>&1 ) \
          || { echo "   does not build: $(grep -m3 -iE 'error|cannot' "$B/_configure.log" "$B/_make.log" 2>/dev/null | cut -c1-240)"; continue; }
    fi
    echo "   ARM options configure leaves in options.h: $(grep -oE 'WOLFSSL_ARM[A-Z0-9_]*( [0-9]+)?|WOLFSSL_ARMASM[A-Z0-9_]*' "$I/include/wolfssl/options.h" | sort -u | tr '\n' ' ')"
    echo "   build flags: CFLAGS with $(grep -m1 -E '^CFLAGS = ' "$B/Makefile" | grep -oE ' -O[0-9s]| -m[a-z0-9=.-]+' | tr -d '\n'); AM_CPPFLAGS with: $(grep -m1 -E '^AM_CPPFLAGS' "$B/Makefile" | grep -oE '(-march|-mfpu|-marm|-mthumb|-mcpu)[^ ]*|-DWOLFSSL_ARM[A-Z0-9_=]*' | tr '\n' ' ')"
    FL="-O2 -static -w -DWOLFSSL_COMMIT=\"$C12\" -DVARIANT=\"$VAR\" -I$I/include"
    $CC $FL -I"$HERE" "$HERE/mlkem_wolfssl.c" "$I/lib/libwolfssl.a" -lm -lpthread -o "$B/mk" 2>"$B/mk.log" \
      && $CC $FL -I"$HERE" "$HERE/mldsa_wolfssl.c" "$I/lib/libwolfssl.a" -lm -lpthread -o "$B/md" 2>"$B/md.log" \
      && $CC $FL -I"$HERE" "$HERE/sign_wolfssl.c" "$I/lib/libwolfssl.a" -lm -lpthread -o "$B/mf" 2>"$B/mf.log" \
      || { echo "   the adapters do not build: $(cat "$B"/m?.log | grep -m3 -E 'error|undefined' | cut -c1-240)"; continue; }
    echo "   binary: $(file -b "$B/mk" | cut -d, -f1-3)"

    # 1. Which code is in the binary and whether it runs
    echo "   symbols in the ML-KEM binary: mlkem_arm32_* $($NM "$B/mk" | grep -c ' mlkem_arm32_'), mlkem_thumb2_* $($NM "$B/mk" | grep -c ' mlkem_thumb2_'), *_neon $($NM "$B/mk" | grep -c '_neon$'), BlockSha3 $($NM "$B/mk" | grep -c ' BlockSha3$')"
    echo "   symbols in the ML-DSA binary: mldsa_*_neon $($NM "$B/md" | grep -c ' mldsa_.*_neon$'), sha3_*_neon $($NM "$B/md" | grep -c ' sha3_.*_neon$'), BlockSha3 $($NM "$B/md" | grep -c ' BlockSha3$')"
    for F in mlkem_arm32_ntt mlkem_thumb2_ntt; do
        has_sym "$B/mk" $F && echo "   $F as assembled: $(func_n "$B/mk" $F) instructions; smulbb $(func_ins "$B/mk" $F smulbb), movt $(func_ins "$B/mk" $F movt), sbfx $(func_ins "$B/mk" $F sbfx), mul $(func_ins "$B/mk" $F mul), lsl $(func_ins "$B/mk" $F lsl)"
    done
    has_sym "$B/mk" BlockSha3 && echo "   BlockSha3 as assembled: $(func_n "$B/mk" BlockSha3) instructions, $(func_dq "$B/mk" BlockSha3) with d/q registers (NEON)"
    echo "   run of ML-KEM-768 (1 vector of each file) under qemu -d in_asm:"
    trace $CPU "$B/mk" "$VEC/mlkem_mini_768.txt" 768 "mlkem_arm32_ntt mlkem_arm32_invntt mlkem_arm32_basemul_mont mlkem_arm32_basemul_mont_add mlkem_arm32_rej_uniform mlkem_arm32_csubq mlkem_thumb2_ntt mlkem_thumb2_invntt mlkem_thumb2_basemul_mont mlkem_thumb2_rej_uniform mlkem_thumb2_vec_compress_10 BlockSha3 sha3_blocksx3_neon sha3_128_blocksx3_seed_neon wc_MlKemKey_Decapsulate"
    echo "   run of ML-DSA-65 (2 valid signatures) under qemu -d in_asm:"
    trace $CPU "$B/md" "$VEC/mldsa_mini_65.txt" 65 "mldsa_ntt_neon mldsa_invntt_neon mldsa_use_hint_q32_neon mldsa_rej_uniform_neon mldsa_decode_t1_neon sha3_128_blocksx3_seed_neon BlockSha3 wc_MlDsaKey_VerifyCtx"
    echo "   run of ML-DSA-44 (2 valid signatures) under qemu -d in_asm:"
    trace $CPU "$B/md" "$VEC/mldsa_mini_44.txt" 44 "mldsa_use_hint_q88_neon"
    echo "   run of ML-DSA-44 signing (1 valid vector from the seed) under qemu -d in_asm:"
    trace $CPU "$B/mf" "$VEC/sign_mini_44.txt" 44 "mldsa_decompose_q88_neon mldsa_make_hint_neon mldsa_vec_check_low_neon mldsa_extract_coeffs_eta2_neon mldsa_ntt_neon BlockSha3 wc_MlDsaKey_SignCtxWithSeed"

    # 2. Vectors
    { kem $CPU "$B/mk"; dsa $CPU "$B/md"; sign $CPU "$B/mf" auto; } >"$O"
    cat "$O"
    # 3. Negative controls
    kem_control $CPU "$B/mk"
    dsa_control $CPU "$B/md"
    sign_control $CPU "$B/mf" auto
done
