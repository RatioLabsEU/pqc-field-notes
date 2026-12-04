#!/usr/bin/env bash
# 32-bit ARM: OpenSSL (main branch), with all the ML-KEM and ML-DSA vectors (verification and signing).
# Usage:  bash openssl.sh [asm|no-asm ...] > openssl.log
#
# OpenSSL's ML-KEM and ML-DSA are C (crypto/ml_kem, crypto/ml_dsa). The only 32-bit ARM code underneath is
# SHA-3/SHAKE: with the linux-armv4 target, crypto/sha/build.info builds keccak1600-armv4.S (SHA3_absorb,
# SHA3_squeeze and KeccakF1600_int, in 32-bit integers with the 64-bit lanes interleaved). That file also has
# SHA3_absorb_neon and SHA3_squeeze_neon, but no C code calls them: there is no run-time choice.
#   asm      ./Configure linux-armv4 (with assembly)
#   no-asm   ./Configure linux-armv4 no-asm (Keccak in C, keccak1600.c)
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
. "$(dirname "$0")/common.sh"
COMMIT=354f1cf64842dc03f30a97a3a4fd8a7b48e40807   # 19-11-2026
[ $# -gt 0 ] || set -- asm no-asm
fetch_src openssl https://github.com/openssl/openssl.git $COMMIT || exit 2
S="$SRC/openssl"
vectors
minis
header "OpenSSL (openssl/openssl) commit $COMMIT, $(git -C "$S" log -1 --format=%ci), $(grep -E '^(MAJOR|MINOR|PATCH|PRE_RELEASE_TAG)=' "$S/VERSION.dat" | cut -d= -f2 | tr '\n' ' ')"
echo "# Interface: EVP (EVP_PKEY-ML-KEM, EVP_KEM-ML-KEM, EVP_PKEY-ML-DSA, EVP_SIGNATURE-ML-DSA)"

for VAR in "$@"; do
    case $VAR in asm) EXTRA= ;; no-asm) EXTRA=no-asm ;; *) echo "unknown variant: $VAR"; continue ;; esac
    B="$BLD/openssl-$VAR"; O="$OUT/openssl-$VAR.txt"
    echo; echo "== variant $VAR: Configure linux-armv4 --cross-compile-prefix=arm-linux-gnueabihf- no-shared no-tests no-docs $EXTRA -march=armv7-a -mfpu=neon; run with qemu-arm -cpu $CPU_V7"
    if [ ! -f "$B/libcrypto.a" ]; then
        rm -rf "$B"; mkdir -p "$B"
        ( cd "$B" && "$S/Configure" linux-armv4 --cross-compile-prefix=arm-linux-gnueabihf- no-shared no-tests no-docs $EXTRA \
              -march=armv7-a -mfpu=neon >_configure.log 2>&1 && make -j2 build_generated >_make.log 2>&1 && make -j2 libcrypto.a >>_make.log 2>&1 ) \
          || { echo "   does not build: $(tail -n 3 "$B/_make.log" "$B/_configure.log" 2>/dev/null | cut -c1-240)"; continue; }
    fi
    echo "   Keccak built: $(ls "$B"/crypto/sha/*keccak1600*.o 2>/dev/null | xargs -n1 basename | tr '\n' ' ')"
    FL2="-O2 -march=armv7-a -mfpu=neon -static -w -DOPENSSL_COMMIT=\"${COMMIT:0:12}\" -DVARIANT=\"$VAR\" -I$B/include -I$S/include"
    LIBS="$B/libcrypto.a -latomic -ldl -lpthread"
    $CC $FL2 -I"$HERE" "$HERE/mlkem_openssl.c" $LIBS -o "$B/mk" 2>"$B/mk.log" \
      && $CC $FL2 -I"$HERE" "$HERE/mldsa_openssl.c" $LIBS -o "$B/md" 2>"$B/md.log" \
      && $CC $FL2 -I"$HERE" "$HERE/sign_openssl.c" $LIBS -o "$B/mf" 2>"$B/mf.log" \
      || { echo "   the adapters do not build: $(cat "$B"/m?.log | grep -m3 -E 'error|undefined' | cut -c1-240)"; continue; }
    echo "   binary: $(file -b "$B/mk" | cut -d, -f1-3)"
    for F in KeccakF1600_int KeccakF1600_neon SHA3_absorb SHA3_absorb_neon; do
        has_sym "$B/mk" $F && echo "   $F in the binary: $(func_n "$B/mk" $F) instructions, $(func_dq "$B/mk" $F) with d/q registers"
    done
    echo "   run of ML-KEM-768 (1 vector of each file) under qemu -d in_asm:"
    trace $CPU_V7 "$B/mk" "$VEC/mlkem_mini_768.txt" 768 "SHA3_absorb SHA3_squeeze KeccakF1600_int KeccakF1600 SHA3_absorb_neon KeccakF1600_neon $($NM "$B/mk" | awk '{print $3}' | grep -E '^ossl_ml_kem_(decap|encap_seed|genkey|parse_public_key)$|^(scalar_ntt|scalar_inverse_ntt)$' | sort -u | tr '\n' ' ')"
    echo "   Keccak/SHA-3 functions with the most executed blocks in those ML-KEM-768 vectors:"
    trace_top $CPU_V7 "$B/mk" "$VEC/mlkem_mini_768.txt" 768 '^(SHA3|Keccak|ossl_sha3|sha3_|keccak)' 6
    echo "   run of ML-DSA-65 (2 valid signatures) under qemu -d in_asm:"
    trace $CPU_V7 "$B/md" "$VEC/mldsa_mini_65.txt" 65 "SHA3_absorb SHA3_squeeze KeccakF1600_int KeccakF1600 $($NM "$B/md" | awk '{print $3}' | grep -E '^ossl_ml_dsa_(verify|poly_ntt|poly_ntt_inverse)$' | sort -u | tr '\n' ' ')"
    { kem $CPU_V7 "$B/mk"; dsa $CPU_V7 "$B/md"; sign $CPU_V7 "$B/mf"; } >"$O"
    cat "$O"
    kem_control $CPU_V7 "$B/mk"
    dsa_control $CPU_V7 "$B/md"
    sign_control $CPU_V7 "$B/mf"
done
