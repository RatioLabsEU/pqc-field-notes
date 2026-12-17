#!/usr/bin/env bash
# Passes to the libraries the vectors that the programs of ../major-libraries answer themselves because of a length:
#
#   contexts  ML-DSA contexts longer than 255 bytes: SymCrypt, liboqs and PQClean. Wycheproof, and family E10 of
#             RatioLabsEU/pqc-edge-vectors. Control: PQClean with its own check removed.
#   aws-lc    ML-DSA and ML-KEM keys and ciphertexts of the wrong length, through AWS-LC's EVP_PKEY interface.
#   seeds     ML-KEM seeds that are not 64 bytes long: OpenSSL, BoringSSL, wolfSSL, SymCrypt, AWS-LC, Bouncy Castle, Go
#             and CIRCL. Control: the same seeds cut or padded to 64 bytes.
#
# The libraries are built by ../major-libraries/run.sh, at its commits and with its options, under
# $WORK/major-libraries; this script calls it for the ones not built yet (it also runs its own tests on them; its output
# goes to $WORK/adapter-lengths/build.log).
#
# Needs: Linux x86_64 and what ../major-libraries/run.sh needs for these libraries (see its README).
#
# Usage:  ./run.sh [contexts] [aws-lc] [seeds]        (no arguments: all three)
#         set WORK=/some/dir to choose the working directory
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ML="$(cd "$HERE/../major-libraries" && pwd)"
export WORK="${WORK:-$HOME/pqc-field-notes-work}"
EDGE_COMMIT=b7069df87101be9e42bb6136e3fcb275258c5d5a       # RatioLabsEU/pqc-edge-vectors
BC_JAR=bcprov-jdk18on-1.87.jar
M="$WORK/major-libraries"; V="$WORK/vectors"; W="$WORK/adapter-lengths"
E="$W/e10"; S="$W/src"; X="$W/bin"
mkdir -p "$E" "$S" "$X"

rev() { git -C "$1" rev-parse --short=12 HEAD; }
die() { echo "## $*"; exit 2; }
static_crypto() { find "$1" -name libcrypto.a 2>/dev/null | head -n1; }

# ---------------------------------------------------------------------------------------------------------------------
# Libraries and vectors. ../major-libraries/run.sh also writes the Wycheproof vectors as text in $WORK/vectors.
MISSING=""
[ -f "$M/wolfssl-mlkem/_inst/lib/libwolfssl.a" ] || MISSING="$MISSING wolfssl"
[ -f "$M/openssl/libcrypto.a" ] || MISSING="$MISSING openssl"
[ -n "$(static_crypto "$M/boringssl/_build")" ] || MISSING="$MISSING boringssl"
[ -n "$(static_crypto "$M/aws-lc/_build")" ] || MISSING="$MISSING aws-lc"
[ -f "$M/SymCrypt/_build/lib/libsymcrypt_common.a" ] || MISSING="$MISSING symcrypt"
{ [ -f "$M/liboqs-mldsa/_build-dist/lib/liboqs.a" ] && [ -f "$M/liboqs-mldsa/_build-generic/lib/liboqs.a" ]; } || MISSING="$MISSING liboqs"
[ -d "$M/PQClean/.git" ] || MISSING="$MISSING pqclean"
[ -f "$M/go-mlkem/go.sum" ] || MISSING="$MISSING go"
[ -f "$M/bouncycastle/$BC_JAR" ] || MISSING="$MISSING java"
if [ -n "$MISSING" ]; then
    # shellcheck disable=SC2086
    bash "$ML/run.sh" $MISSING >"$W/build.log" 2>&1 || true
fi
EDGE="$W/pqc-edge-vectors"
[ -d "$EDGE/.git" ] || { git init -q "$EDGE" && git -C "$EDGE" remote add origin https://github.com/RatioLabsEU/pqc-edge-vectors.git; } \
    || die "git init failed"
[ "$(git -C "$EDGE" rev-parse -q --verify HEAD 2>/dev/null)" = "$EDGE_COMMIT" ] || { git -C "$EDGE" fetch -q --depth 1 origin "$EDGE_COMMIT" \
    && git -C "$EDGE" -c advice.detachedHead=false checkout -q FETCH_HEAD; } || die "could not fetch pqc-edge-vectors"
for P in 44 65 87; do
    python3 "$ML/wycheproof_to_text.py" "$EDGE/vectors/e10/"mldsa_${P}_*_test.json >"$E/mldsa_$P.txt" || die "E10, ML-DSA-$P"
done
echo "Machine: $(uname -srm); $(gcc --version | head -1)"
echo "Wycheproof $(rev "$WORK/wycheproof"); pqc-edge-vectors $(rev "$EDGE"), family E10"
echo
echo "########## Vectors with an input of the wrong length"
echo "== Wycheproof"
python3 "$HERE/count_lengths.py" "$V"/mldsa_{44,65,87}.txt "$V"/mlkem_{512,768,1024}.txt || exit 2
echo "== E10"
python3 "$HERE/count_lengths.py" "$E"/mldsa_{44,65,87}.txt || exit 2

SC="$M/SymCrypt/_build"
SC_LIBS="-Wl,--start-group $SC/lib/libsymcrypt_common.a $SC/lib/libsymcrypt_mlkem.a $SC/lib/libsymcrypt_posixusermode.a -Wl,--end-group -lpthread"

# ---------------------------------------------------------------------------------------------------------------------
# The programs of ../major-libraries without the line that leaves out the long contexts (SymCrypt) or without that
# condition (liboqs and PQClean). Nothing else changes in them.
run_contexts() {
    local P D B L K Z NS SRC COMMON PQ="$M/PQClean"
    sed '/if (nctx > 255) return 0;/d' "$ML/mldsa_symcrypt.c" >"$S/mldsa_symcrypt.c"
    sed 's/npk != PK_LEN || nctx > 255/npk != PK_LEN/' "$ML/wycheproof_mldsa.c" >"$S/wycheproof_mldsa.c"
    for B in mldsa_symcrypt.c wycheproof_mldsa.c; do
        [ "$(diff "$ML/$B" "$S/$B" | grep -c '^<')" = 1 ] || die "$B is not the version this script was written for"
    done

    echo "== SymCrypt $(rev "$M/SymCrypt")"
    # shellcheck disable=SC2086
    gcc -O2 -w -I"$M/SymCrypt/inc" -I"$SC/inc" -I"$ML" "$S/mldsa_symcrypt.c" $SC_LIBS -o "$X/symcrypt_md" 2>"$X/link.log" || die "SymCrypt: does not build"
    for D in "$V" "$E"; do for P in 44 65 87; do "$X/symcrypt_md" "$D/mldsa_$P.txt" "$P"; done; done

    for B in dist generic; do
        L="$M/liboqs-mldsa/_build-$B"
        echo "== liboqs 0.16.0 $(rev "$M/liboqs-mldsa"), build \"$B\""
        for P in 44 65 87; do
            gcc -O2 -w -DWITH_LIBOQS -DALG="\"ML-DSA-$P\"" -I"$L/include" "$S/wycheproof_mldsa.c" "$L/lib/liboqs.a" -lm -lpthread -o "$X/liboqs_md" || die "liboqs: does not build"
            for D in "$V" "$E"; do "$X/liboqs_md" "$D/mldsa_$P.txt"; done
        done
    done

    COMMON="$PQ/common/fips202.c $PQ/common/sha2.c $PQ/common/aes.c $PQ/common/randombytes.c $PQ/common/sp800-185.c"
    for K in library control; do
        if [ "$K" = library ]; then echo "== PQClean $(rev "$PQ"), ML-DSA clean"
        else
            echo "== CONTROL: a copy of that PQClean code without its own check of the context length. The vectors that only"
            echo "   that check rejects must now be accepted; the program of ../major-libraries does not see it"
        fi
        for P in 44 65 87; do
            NS="PQCLEAN_MLDSA${P}_CLEAN"; D="$S/pqclean-$K-$P"
            rm -rf "$D"; cp -r "$PQ/crypto_sign/ml-dsa-$P/clean" "$D"
            if [ "$K" = control ]; then
                sed -i 's/ctxlen > 255/0/' "$D/sign.c"      # in signing and in verification
            fi
            for Z in adapter-lengths major-libraries; do
                [ "$K $Z" = "library major-libraries" ] && continue
                SRC="$S/wycheproof_mldsa.c"; [ "$Z" = major-libraries ] && SRC="$ML/wycheproof_mldsa.c"
                # shellcheck disable=SC2086
                gcc -O2 -w -DNS="$NS" -I"$PQ/common" -I"$D" "$SRC" "$D"/*.c $COMMON -o "$X/pqclean_md" || die "PQClean: does not build"
                [ "$K" = control ] && echo "-- ML-DSA-$P, program of $Z"
                for B in "$V" "$E"; do "$X/pqclean_md" "$B/mldsa_$P.txt"; done >"$X/pqclean.out"
                cat "$X/pqclean.out"
                # In the control, the program of this directory must see the defect: 2 vectors of each collection.
                [ "$K $Z" = "control adapter-lengths" ] && [ "$(grep -c 'INVALID ACCEPTED=2 ' "$X/pqclean.out")" != 2 ] && die "the control does not work"
            done
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
run_awslc() {
    local L P D I="$M/aws-lc/include"
    L="$(static_crypto "$M/aws-lc/_build")"
    echo "== AWS-LC $(rev "$M/aws-lc"), EVP_PKEY interface"
    gcc -O2 -I"$I" -I"$ML" "$HERE/mldsa_awslc_evp.c" "$L" -lpthread -ldl -o "$X/awslc_md" || die "AWS-LC: does not build"
    gcc -O2 -I"$I" -I"$ML" "$HERE/mlkem_awslc_evp.c" "$L" -lpthread -ldl -o "$X/awslc_mk" || die "AWS-LC: does not build"
    for D in "$V" "$E"; do for P in 44 65 87; do SHOW_KEYS=1 "$X/awslc_md" "$D/mldsa_$P.txt" "$P"; done; done
    for P in 512 768 1024; do "$X/awslc_mk" "$V/mlkem_$P.txt" "$P"; done
}

# ---------------------------------------------------------------------------------------------------------------------
run_seeds() {
    local P C L GO J="$M/bouncycastle/$BC_JAR"
    gcc -O2 -I"$M/openssl/include" -I"$HERE" "$HERE/seeds_openssl.c" "$M/openssl/libcrypto.a" -ldl -lpthread -o "$X/seeds_openssl" || die "OpenSSL: does not build"
    g++ -O2 -std=c++17 -I"$M/boringssl/include" -I"$HERE" "$HERE/seeds_boringssl.cc" "$(static_crypto "$M/boringssl/_build")" -lpthread -o "$X/seeds_boringssl" || die "BoringSSL: does not build"
    gcc -O2 -I"$M/wolfssl-mlkem/_inst/include" -I"$HERE" "$HERE/seeds_wolfssl.c" "$M/wolfssl-mlkem/_inst/lib/libwolfssl.a" -lm -lpthread -o "$X/seeds_wolfssl" || die "wolfSSL: does not build"
    # shellcheck disable=SC2086
    gcc -O2 -w -I"$M/SymCrypt/inc" -I"$SC/inc" -I"$HERE" "$HERE/seeds_symcrypt.c" $SC_LIBS -o "$X/seeds_symcrypt" 2>"$X/link.log" || die "SymCrypt: does not build"
    gcc -O2 -I"$M/aws-lc/include" -I"$HERE" "$HERE/seeds_awslc.c" "$(static_crypto "$M/aws-lc/_build")" -lpthread -ldl -o "$X/seeds_awslc" || die "AWS-LC: does not build"
    javac -cp "$J" -d "$X" "$HERE/java/SeedsBC.java" || die "Bouncy Castle: does not build"
    GO="$M/go1.27.3/go/bin/go"; [ -x "$GO" ] || GO="$(command -v go)"      # as in ../major-libraries/run.sh
    rm -rf "$W/go"; mkdir -p "$W/go"; cp "$HERE/go/main.go" "$M/go-mlkem/go.mod" "$M/go-mlkem/go.sum" "$W/go/"
    ( cd "$W/go" && GOTOOLCHAIN=local GOFLAGS=-mod=mod GOPATH="$M/gopath" GOMODCACHE="$M/gopath/pkg/mod" GOCACHE="$M/gocache" "$GO" build -o "$X/seeds_go" . ) || die "Go: does not build"

    echo "== OpenSSL $(rev "$M/openssl"), BoringSSL $(rev "$M/boringssl"), wolfSSL $(rev "$M/wolfssl-mlkem"), SymCrypt $(rev "$M/SymCrypt"),"
    echo "   AWS-LC $(rev "$M/aws-lc"), $BC_JAR, $("$GO" version | cut -d' ' -f3), CIRCL $(awk '/cloudflare\/circl/ {print $NF}' "$M/go-mlkem/go.mod")"
    for C in "" pad; do
        [ "$C" = pad ] && echo "== CONTROL: the same seeds cut or padded with zeros to 64 bytes. All must be accepted"
        {
            for L in openssl boringssl wolfssl symcrypt awslc; do
                for P in 512 768 1024; do CONTROL=$C "$X/seeds_$L" "$V/mlkem_$P.txt" "$P"; done
            done
            CONTROL=$C java -cp "$J:$X" SeedsBC "$V"
            CONTROL=$C "$X/seeds_go" "$V"
        } >"$X/seeds.out"
        cat "$X/seeds.out"
        # 22 lines: 8 libraries with 3 parameter sets, less ML-KEM-512 in BoringSSL and Go.
        [ "$C" = pad ] && [ "$(grep -c 'refused 0.*ACCEPTED=20 ' "$X/seeds.out")" != 22 ] && die "the control does not work"
    done
}

[ $# -eq 0 ] && set -- contexts aws-lc seeds
for A in "$@"; do
    echo
    case "$A" in
        contexts) echo "########## ML-DSA contexts longer than 255 bytes"; run_contexts ;;
        aws-lc)   echo "########## AWS-LC through its EVP_PKEY interface"; run_awslc ;;
        seeds)    echo "########## ML-KEM seeds that are not 64 bytes long"; run_seeds ;;
        *)        echo "unknown: $A" ;;
    esac
done
exit 0
