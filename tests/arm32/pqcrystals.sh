#!/usr/bin/env bash
# 32-bit ARM: the pq-crystals reference code (kyber/ref and dilithium/ref, FIPS 203 and 204 versions).
# Usage:  bash pqcrystals.sh > pqcrystals.log
#
# They are portable C, with no ARM code. Variants: ARMv7-A with NEON available, ARMv7-A without NEON, and an x86_64
# reference run built with the native gcc from the same code and the same vector files. The Kyber reference code
# does not perform the input checks of FIPS 203 (§7.2 modulus of ek, §7.3 hash of ek in dk): it is expected to accept
# invalid keys of the right length, and the x86_64 run tells whether that is specific to 32 bits or general.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
. "$(dirname "$0")/common.sh"
KCOMMIT=3edd5af5991927164edd4aacebfcbee00b8064e7   # 02-08-2026
DCOMMIT=d35ba3fe5449bee3e6d43e1f296c3ca818bd36be   # 03-06-2026
fetch_src kyber https://github.com/pq-crystals/kyber.git $KCOMMIT || exit 2
fetch_src dilithium https://github.com/pq-crystals/dilithium.git $DCOMMIT || exit 2
K="$SRC/kyber/ref"; D="$SRC/dilithium/ref"
vectors
header "pq-crystals/kyber commit $KCOMMIT ($(git -C "$SRC/kyber" log -1 --format=%ci)) and pq-crystals/dilithium commit $DCOMMIT ($(git -C "$SRC/dilithium" log -1 --format=%ci)), ref/ directories"
echo "# Interface: ref/api.h; kyber: keypair_derand, enc_derand, dec (KYBER_K = 2, 3, 4); dilithium: verify (DILITHIUM_MODE = 2, 3, 5)"

for VAR in neon no-neon x86_64; do
    case $VAR in
        neon)     XCC=$CC; FL="$FL_NEON"; CPU=$CPU_V7; ST=-static ;;
        no-neon)  XCC=$CC; FL="$FL_NO_NEON"; CPU=$CPU_V7; ST=-static ;;
        x86_64)   XCC=gcc; FL="-O2"; CPU=native; ST= ;;
    esac
    echo; echo "== variant $VAR: $XCC $FL; $( [ $CPU = native ] && echo 'run on x86_64 without emulation (reference run)' || echo "run with qemu-arm -cpu $CPU")"

    # kyber/ref
    B="$BLD/kyber-$VAR"; rm -rf "$B"; mkdir -p "$B"
    for KK in 2 3 4; do
        for f in kem indcpa polyvec poly ntt cbd reduce verify symmetric-shake; do
            $XCC $FL -DKYBER_K=$KK -I"$K" -c "$K/$f.c" -o "$B/k${KK}_$f.o" || { echo "   kyber $f K=$KK does not build"; continue 3; }
        done
    done
    $XCC $FL -I"$K" -c "$K/fips202.c" -o "$B/fips202.o" && $XCC $FL -I"$K" -c "$K/randombytes.c" -o "$B/randombytes.o" || continue
    $XCC $FL $ST -DVARIANT="\"$VAR\"" -DKYBER_COMMIT="\"${KCOMMIT:0:12}\"" -I"$K" -I"$HERE" "$HERE/mlkem_kyberref.c" \
        "$B"/*.o -o "$B/mk" 2>"$B/adapter.log" || { echo "   the kyber adapter does not build: $(grep -m3 -E 'error|undefined' "$B/adapter.log")"; continue; }
    echo "   kyber: binary $(file -b "$B/mk" | cut -d, -f1-3); instructions with q registers (NEON) in the objects: $(neon_q "$B"/k*.o "$B"/fips202.o)"
    if [ $CPU != native ]; then
        echo "   run of ML-KEM-768 (1 vector of each file) under qemu -d in_asm:"
        trace $CPU "$B/mk" "$VEC/mlkem_mini_768.txt" 768 "pqcrystals_kyber768_ref_keypair_derand pqcrystals_kyber768_ref_enc_derand pqcrystals_kyber768_ref_dec pqcrystals_kyber768_ref_poly_ntt pqcrystals_kyber768_ref_poly_invntt_tomont pqcrystals_kyber768_ref_montgomery_reduce pqcrystals_kyber_fips202_ref_shake128_squeezeblocks"
    fi
    kem $CPU "$B/mk" >"$OUT/kyber-$VAR.txt"
    cat "$OUT/kyber-$VAR.txt"
    kem_control $CPU "$B/mk"

    # dilithium/ref
    B="$BLD/dilithium-$VAR"; rm -rf "$B"; mkdir -p "$B"
    for M in 2 3 5; do
        for f in sign packing polyvec poly ntt reduce rounding symmetric-shake; do
            $XCC $FL -DDILITHIUM_MODE=$M -I"$D" -c "$D/$f.c" -o "$B/d${M}_$f.o" || { echo "   dilithium $f mode $M does not build"; continue 3; }
        done
    done
    $XCC $FL -I"$D" -c "$D/fips202.c" -o "$B/fips202.o" && $XCC $FL -I"$D" -c "$D/randombytes.c" -o "$B/randombytes.o" || continue
    $XCC $FL $ST -DVARIANT="\"$VAR\"" -DDILITHIUM_COMMIT="\"${DCOMMIT:0:12}\"" -I"$D" -I"$HERE" "$HERE/mldsa_dilithiumref.c" \
        "$B"/*.o -o "$B/md" 2>"$B/adapter.log" || { echo "   the dilithium adapter does not build: $(grep -m3 -E 'error|undefined' "$B/adapter.log")"; continue; }
    echo "   dilithium: binary $(file -b "$B/md" | cut -d, -f1-3); instructions with q registers (NEON) in the objects: $(neon_q "$B"/d*.o "$B"/fips202.o)"
    if [ $CPU != native ]; then
        echo "   run of ML-DSA-65 (2 valid signatures) under qemu -d in_asm:"
        trace $CPU "$B/md" "$VEC/mldsa_mini_65.txt" 65 "pqcrystals_dilithium3_ref_verify pqcrystals_dilithium3_ref_ntt pqcrystals_dilithium3_ref_invntt_tomont pqcrystals_dilithium3_ref_montgomery_reduce pqcrystals_dilithium3_ref_use_hint pqcrystals_dilithium_fips202_ref_shake256_squeezeblocks"
    fi
    dsa $CPU "$B/md" >"$OUT/dilithium-$VAR.txt"
    cat "$OUT/dilithium-$VAR.txt"
    dsa_control $CPU "$B/md"
done

echo; echo "== discrepancies, 32-bit ARM against the x86_64 reference run (same DISCREPANCY lines)"
for L in kyber dilithium; do
    for VAR in neon no-neon; do
        a="$OUT/$L-$VAR.txt"; x="$OUT/$L-x86_64.txt"
        [ -f "$a" ] && [ -f "$x" ] || { echo "   $L $VAR: one of the two outputs is missing"; continue; }
        echo "   $L $VAR: $(discrepancies "$a" | wc -l) discrepancies on ARM, $(discrepancies "$x" | wc -l) on x86_64; different between them: $(diff <(discrepancies "$a") <(discrepancies "$x") | grep -c '^[<>]')"
    done
done
