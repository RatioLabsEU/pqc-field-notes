#!/usr/bin/env bash
# Run the Wycheproof ML-DSA SIGNING vectors (testvectors_v1/mldsa_{44,65,87}_sign_seed_test.json and
# mldsa_{44,65,87}_sign_noseed_test.json, commit 65ca494727a5) against ML-DSA implementations, through their public
# interfaces.
#
# C and C++ libraries (adapters in c/, shared harness c/sign_harness.h):
#
#   wolfssl     wolfSSL, development branch at 511ea63482eb, --enable-intelasm; modes auto, no-avx512, no-avx2
#   openssl     OpenSSL 354f1cf64842
#   boringssl   BoringSSL 12cb59022ae9 (signs only with its own randomness: signatures verified, not compared)
#   aws-lc      AWS-LC 784feabf5fe3 (signs only with its own randomness: signatures verified, not compared)
#   symcrypt    SymCrypt 286762b7730e
#   liboqs      liboqs 0.16.0, "dist" build (optimized code chosen at run time) and "generic" build (portable C)
#   botan       Botan 3a5a820fa54e
#   leancrypto  leancrypto 1.9.1, default build (AVX2 chosen at run time) and C-only build (-Ddisable-asm=true)
#
# All but leancrypto are built by ../major-libraries/run.sh, at the same commits and with the same options, under
# $WORK/major-libraries; this script calls it for the ones not built yet (as a side effect it also runs the
# verification vectors on them, a useful control). Its output, and that of the leancrypto build done here, goes to
# $WORK/mldsa-signing/c/build.log. Every signature produced is verified again with OpenSSL (c/cross_verify.c), and at
# the end the signatures made with the "InvalidPrivateKey" keys are compared across libraries (c/compare_invalid.sh).
#
# Other languages: see languages.sh (arguments go java jdk rust zig npm python nuget go-small rust-small swift php dart).
#
# Needs, for the C libraries: Linux x86_64, git, curl, python3 with venv, gcc, g++, cmake, make, perl, autoconf,
# automake, libtool and xxd (meson and ninja are installed in a virtual environment). For the other languages, see
# languages.sh. Everything is downloaded and built under $WORK. Nothing is installed system-wide.
#
# Usage:  ./run.sh [wolfssl] [openssl] [boringssl] [aws-lc] [symcrypt] [liboqs] [botan] [leancrypto] [language ...]
#         (no arguments: all of them)        set WORK=/some/dir to choose the working directory
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-$HOME/pqc-field-notes-work}"
WYCHEPROOF_COMMIT=65ca494727a5
LEANCRYPTO_VERSION=1.9.1
W="$WORK/mldsa-signing"
mkdir -p "$W"

fetch() { # url dir ref
    [ -d "$2/.git" ] && return 0
    git clone --quiet "$1" "$2" && git -C "$2" -c advice.detachedHead=false checkout --quiet "$3"
}
fetch https://github.com/C2SP/wycheproof.git "$WORK/wycheproof" "$WYCHEPROOF_COMMIT" || exit 2

# ---------------------------------------------------------------------------------------------------------------------
# C and C++ libraries. Work directory $W/c: vectors as text (vectors/), test programs (bin/), the signatures each
# library produced, for the cross-verification (cross/), and the leancrypto build.
C_ALL="wolfssl openssl boringssl aws-lc symcrypt liboqs botan leancrypto"
ML="$WORK/major-libraries"        # builds made by ../major-libraries/run.sh
CW="$W/c"; CV="$CW/vectors"; CX="$CW/bin"; CC="$CW/cross"
WY="$WORK/wycheproof"

c_rev() { echo "$(git -C "$1" rev-parse --short=12 HEAD) ($(git -C "$1" log -1 --format=%cs))"; }
c_build_fail() { echo "   test program does not build:"; grep -m6 -E 'error|undefined' "$1" | cut -c1-220 | sed 's/^/     /'; }

# Summary: the summary lines as they are; the detail lines (they start with two spaces) grouped without the tcId; the
# "Error -NN at ..." lines that leancrypto writes when built with debug=true are counted separately.
c_summary() {
    grep -v '^  \|^Error -[0-9]* at ' "$1"
    grep '^  ' "$1" | sed 's/tcId=[0-9]* //' | sort | uniq -c | sort -rn | cut -c1-260
    local n; n=$(grep -c '^Error -[0-9]* at ' "$1"); [ "$n" -gt 0 ] && echo "      ($n \"Error -NN at ...\" lines from the library removed; by source file:)" \
        && grep -o '^Error -[0-9]* at [^:]*' "$1" | sed 's#\.\./leancrypto-[0-9.]*/##' | sort | uniq -c | sed 's/^/        /'
    return 0
}
# c_run <program> <label> [adapter arguments...]: the three parameter sets and the two files, normal mode (message
# and context; the "Internal" vectors with external mu when the library has that interface).
c_run() {
    local B="$1" E="$2" P K; shift 2
    for P in 44 65 87; do for K in seed noseed; do
        CROSS_FILE="$CC/${E}_$P.txt" "$B" "$CV/sign_${P}_$K.txt" "$P" "$@"
    done; done >"$CX/$E.out" 2>&1
    c_summary "$CX/$E.out"
}
# c_run_mu: the same with MODE=mu (every vector that carries mu is signed with external mu).
c_run_mu() {
    local B="$1" E="$2" P K; shift 2
    for P in 44 65 87; do for K in seed noseed; do
        MODE=mu CROSS_FILE="$CC/${E}_$P.txt" "$B" "$CV/sign_${P}_$K.txt" "$P" "$@"
    done; done >"$CX/${E}_mu.out" 2>&1
    c_summary "$CX/${E}_mu.out"
}
# c_cross <label>: verify with OpenSSL the signatures that this library produced.
c_cross() {
    local E="$1" P
    [ -x "$CX/cross_verify" ] || { echo "   (no cross-verifier)"; return; }
    for P in 44 65 87; do
        if [ -s "$CC/${E}_$P.txt" ]; then "$CX/cross_verify" "$CC/${E}_$P.txt" "$P"; else echo "-> $E ML-DSA-$P: no signature produced"; fi
    done >"$CX/${E}_cross.out" 2>&1
    c_summary "$CX/${E}_cross.out"
}

# c_built <argument>: 0 if ../major-libraries/run.sh has already built that library under $ML.
c_built() {
    case "$1" in
        wolfssl)   [ -f "$ML/wolfssl-mldsa/_inst/lib/libwolfssl.a" ] ;;
        openssl)   [ -f "$ML/openssl/libcrypto.a" ] ;;
        boringssl) [ -n "$(find "$ML/boringssl/_build" -name libcrypto.a 2>/dev/null | head -n1)" ] ;;
        aws-lc)    [ -n "$(find "$ML/aws-lc/_build" -name libcrypto.a 2>/dev/null | head -n1)" ] ;;
        symcrypt)  [ -f "$ML/SymCrypt/_build/lib/libsymcrypt_common.a" ] ;;
        liboqs)    [ -f "$ML/liboqs-mldsa/_build-dist/lib/liboqs.a" ] && [ -f "$ML/liboqs-mldsa/_build-generic/lib/liboqs.a" ] ;;
        botan)     [ -n "$(ls "$ML"/botan/libbotan-*.a 2>/dev/null | head -n1)" ] ;;
        *)         return 0 ;;
    esac
}

# leancrypto 1.9.1 (the same tag and the same two builds as ../c-libraries/run.sh): "def" (default accelerations,
# AVX2 chosen at run time) and "c" (-Ddisable-asm=true). Meson and ninja go in a virtual environment inside $CW.
c_build_leancrypto() {
    local VER="$LEANCRYPTO_VERSION" F="$CW/sources" S="$CW/leancrypto-$LEANCRYPTO_VERSION" B D I OPT
    mkdir -p "$F"
    [ -f "$F/leancrypto-$VER.tar.gz" ] || curl -sSfL -o "$F/leancrypto-$VER.tar.gz" "https://github.com/smuellerDD/leancrypto/archive/refs/tags/v$VER.tar.gz"
    echo "== leancrypto $VER (tag v$VER; sha256 of the tarball $(sha256sum "$F/leancrypto-$VER.tar.gz" | cut -c1-64))"
    [ -d "$S" ] || tar xzf "$F/leancrypto-$VER.tar.gz" -C "$CW"
    for B in def c; do
        OPT="-Ddefault_library=static -Dapps=disabled"; [ "$B" = c ] && OPT="$OPT -Ddisable-asm=true"
        D="$CW/lc-$B"; I="$CW/inst-lc-$B"
        if [ -z "$(find "$I" -name libleancrypto.a 2>/dev/null | head -1)" ]; then
            [ -x "$CW/venv/bin/meson" ] || { python3 -m venv "$CW/venv" && "$CW/venv/bin/pip" -q --disable-pip-version-check install meson ninja; }
            ( export PATH="$CW/venv/bin:$PATH"; cd "$S" && meson setup "$D" --prefix="$I" $OPT >"$CW/_lc_${B}_setup.log" 2>&1 \
              && ninja -C "$D" libleancrypto.a libleancrypto-raw.a libleancrypto-fips.a >"$CW/_lc_${B}_build.log" 2>&1 \
              && meson install -C "$D" --no-rebuild --tags devel >"$CW/_lc_${B}_inst.log" 2>&1 ) \
              && echo "   build $B: ok ($OPT)" || echo "   build $B: fails (see $CW/_lc_${B}_*.log)"
        fi
    done
}

# c_prepare <arguments of this run>: build what is missing (OpenSSL always, for the cross-verification), convert the
# vectors and build the cross-verifier. Runs once, before the first C library.
c_prepare() {
    local X MISSING="" NEED_LC=0 P K
    mkdir -p "$CV" "$CX" "$CC"
    for X in openssl "$@"; do
        case " $C_ALL " in *" $X "*) ;; *) continue ;; esac
        if [ "$X" = leancrypto ]; then NEED_LC=1; continue; fi
        case " $MISSING " in *" $X "*) continue ;; esac
        c_built "$X" || MISSING="$MISSING $X"
    done
    if [ -n "$MISSING" ] || [ "$NEED_LC" = 1 ]; then
        echo "# Building what is missing; the output goes to $CW/build.log"
        {
            if [ -n "$MISSING" ]; then
                echo "#### ../major-libraries/run.sh, WORK=$WORK  $(date -u '+%d-%m-%Y %H:%M') UTC"
                WORK="$WORK" bash "$HERE/../major-libraries/run.sh" $MISSING
                echo "#### ../major-libraries/run.sh finished $(date -u '+%d-%m-%Y %H:%M') UTC"
            fi
            [ "$NEED_LC" = 1 ] && c_build_leancrypto
            echo "#### build step finished $(date -u '+%d-%m-%Y %H:%M') UTC"
        } >>"$CW/build.log" 2>&1
    fi

    echo "# ML-DSA signing, C and C++ libraries. Log written on $(date -u '+%d-%m-%Y %H:%M') UTC."
    echo "# Wycheproof $(git -C "$WY" rev-parse --short=12 HEAD), testvectors_v1/mldsa_NN_sign_{seed,noseed}_test.json"
    echo "# Machine: $(uname -srm); $(gcc --version | head -1); $(nproc) cores"
    echo "# CPU: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//'); $(grep -m1 '^flags' /proc/cpuinfo | grep -ow 'avx2\|avx512f' | sort -u | tr '\n' ' ')"
    for P in 44 65 87; do for K in seed noseed; do
        python3 -I "$HERE/c/sign_to_text.py" "$WY/testvectors_v1/mldsa_${P}_sign_${K}_test.json" >"$CV/sign_${P}_$K.txt"
        echo "#   mldsa_${P}_sign_${K}_test.json: $(wc -l <"$CV/sign_${P}_$K.txt") vectors (sha256 of the JSON $(sha256sum "$WY/testvectors_v1/mldsa_${P}_sign_${K}_test.json" | cut -c1-16)...)"
    done; done
    rm -f "$CC"/*.txt

    # Cross-verifier, linked with the OpenSSL of ../major-libraries/run.sh
    gcc -O2 -w -I"$ML/openssl/include" "$HERE/c/cross_verify.c" "$ML/openssl/libcrypto.a" -ldl -lpthread -o "$CX/cross_verify" 2>"$CX/cross_verify.log" \
        || c_build_fail "$CX/cross_verify.log"
}

c_wolfssl() {
    local S="$ML/wolfssl-mldsa" M
    echo "########## wolfSSL $(c_rev "$S"), --enable-intelasm --enable-mldsa (build from ../major-libraries/run.sh)"
    if gcc -O2 -w -I"$S/_inst/include" -I"$HERE/c" "$HERE/c/sign_wolfssl.c" "$S/_inst/lib/libwolfssl.a" -lm -lpthread -o "$CX/sign_wolfssl" 2>"$CX/sign_wolfssl.log"; then
        for M in auto no-avx512 no-avx2; do echo "#### mode $M"; c_run "$CX/sign_wolfssl" "wolfssl_$M" "$M"; c_run_mu "$CX/sign_wolfssl" "wolfssl_$M" "$M"; done
        c_cross wolfssl_auto; c_cross wolfssl_no-avx512; c_cross wolfssl_no-avx2
    else c_build_fail "$CX/sign_wolfssl.log"; fi
}
c_openssl() {
    local S="$ML/openssl"
    echo "########## OpenSSL $(c_rev "$S"), default build (with assembly)"
    if gcc -O2 -w -I"$S/include" -I"$HERE/c" "$HERE/c/sign_openssl.c" "$S/libcrypto.a" -ldl -lpthread -o "$CX/sign_openssl" 2>"$CX/sign_openssl.log"; then
        c_run "$CX/sign_openssl" openssl; c_run_mu "$CX/sign_openssl" openssl; c_cross openssl
    else c_build_fail "$CX/sign_openssl.log"; fi
}
c_boringssl() {
    local S="$ML/boringssl" LIB
    LIB="$(find "$S/_build" -name libcrypto.a | head -n1)"
    echo "########## BoringSSL $(c_rev "$S"), default build (with assembly)"
    if g++ -O2 -w -std=c++17 -I"$S/include" -I"$HERE/c" "$HERE/c/sign_boringssl.cc" "$LIB" -lpthread -o "$CX/sign_boringssl" 2>"$CX/sign_boringssl.log"; then
        c_run "$CX/sign_boringssl" boringssl; c_run_mu "$CX/sign_boringssl" boringssl; c_cross boringssl
    else c_build_fail "$CX/sign_boringssl.log"; fi
}
c_aws_lc() {
    local S="$ML/aws-lc" LIB
    LIB="$(find "$S/_build" -name libcrypto.a | head -n1)"
    echo "########## AWS-LC $(c_rev "$S"), default build (with assembly)"
    if gcc -O2 -w -I"$S/include" -I"$HERE/c" "$HERE/c/sign_awslc.c" "$LIB" -lpthread -ldl -o "$CX/sign_awslc" 2>"$CX/sign_awslc.log"; then
        c_run "$CX/sign_awslc" awslc; c_run_mu "$CX/sign_awslc" awslc; c_cross awslc
    else c_build_fail "$CX/sign_awslc.log"; fi
}
c_symcrypt() {
    local S="$ML/SymCrypt" B="$ML/SymCrypt/_build" LIBS
    echo "########## SymCrypt $(c_rev "$S"), RelWithDebInfo, non-FIPS (build from ../major-libraries/run.sh)"
    LIBS="-Wl,--start-group $B/lib/libsymcrypt_common.a $B/lib/libsymcrypt_mlkem.a $B/lib/libsymcrypt_posixusermode.a -Wl,--end-group -lpthread"
    if gcc -O2 -w -I"$S/inc" -I"$B/inc" -I"$HERE/c" "$HERE/c/sign_symcrypt.c" $LIBS -o "$CX/sign_symcrypt" 2>"$CX/sign_symcrypt.log"; then
        c_run "$CX/sign_symcrypt" symcrypt; c_run_mu "$CX/sign_symcrypt" symcrypt; c_cross symcrypt
    else c_build_fail "$CX/sign_symcrypt.log"; fi
}
c_liboqs() {
    local VAR B
    for VAR in dist generic; do
        B="$ML/liboqs-mldsa/_build-$VAR"
        echo "########## liboqs $(grep -m1 'OQS_VERSION_TEXT' "$B/include/oqs/oqsconfig.h" | cut -d'"' -f2) at $(c_rev "$ML/liboqs-mldsa"), build \"$VAR\" from ../major-libraries/run.sh; optimized: $(grep -o 'OQS_ENABLE_SIG_ml_dsa_[0-9]*_[a-z0-9_]* 1' "$B/include/oqs/oqsconfig.h" | sed 's/OQS_ENABLE_SIG_//; s/ 1//' | tr '\n' ' ')"
        if gcc -O2 -w -I"$B/include" -I"$HERE/c" "$HERE/c/sign_liboqs.c" "$B/lib/liboqs.a" -lm -lpthread -o "$CX/sign_liboqs_$VAR" 2>"$CX/sign_liboqs.log"; then
            c_run "$CX/sign_liboqs_$VAR" "liboqs_$VAR" "$VAR"; c_cross "liboqs_$VAR"
        else c_build_fail "$CX/sign_liboqs.log"; fi
    done
}
c_botan() {
    local S="$ML/botan" LIB
    LIB="$(ls "$S"/libbotan-*.a | head -n1)"
    echo "########## Botan $(c_rev "$S"), minimized build from ../major-libraries/run.sh (modules ml_dsa, dilithium, system_rng)"
    if g++ -O2 -w -std=c++20 -I"$S/build/include/public" -I"$HERE/c" "$HERE/c/sign_botan.cpp" "$LIB" -lpthread -o "$CX/sign_botan" 2>"$CX/sign_botan.log"; then
        c_run "$CX/sign_botan" botan; c_cross botan
    else c_build_fail "$CX/sign_botan.log"; fi
}
c_leancrypto() {
    local B I L
    for B in def c; do
        I="$CW/inst-lc-$B"; L="$(find "$I" -name libleancrypto.a 2>/dev/null | head -1)"
        echo "########## leancrypto $LEANCRYPTO_VERSION, build \"$B\" ($( [ "$B" = c ] && echo '-Ddisable-asm=true, C only' || echo 'default, AVX2 chosen at run time'))"
        if gcc -O2 -w -I"$I/include" -I"$HERE/c" "$HERE/c/sign_leancrypto.c" "$L" -lpthread -o "$CX/sign_lc_$B" 2>"$CX/sign_lc.log"; then
            export LC_NAME="leancrypto $LEANCRYPTO_VERSION $B"
            c_run "$CX/sign_lc_$B" "leancrypto_$B"; c_run_mu "$CX/sign_lc_$B" "leancrypto_$B"; c_cross "leancrypto_$B"
        else c_build_fail "$CX/sign_lc.log"; fi
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# Other languages: languages.sh defines LANG_ALL and one function lang_<argument> per argument.
[ -f "$HERE/languages.sh" ] && . "$HERE/languages.sh"

[ $# -eq 0 ] && set -- $C_ALL ${LANG_ALL:-}
C_RAN=0
for X in "$@"; do
    case "$X" in
        wolfssl|openssl|boringssl|aws-lc|symcrypt|liboqs|botan|leancrypto)
            [ "$C_RAN" = 1 ] || c_prepare "$@"
            C_RAN=1
            echo
            "c_${X//-/_}" ;;
        *)
            f="lang_${X//-/_}"
            if declare -F "$f" >/dev/null; then ( "$f" ); else echo "unknown: $X"; fi ;;
    esac
done
if [ "$C_RAN" = 1 ]; then
    echo
    echo "########## Signatures made with the InvalidPrivateKey keys: sha256 (16 hex digits) of each library's signature"
    bash "$HERE/c/compare_invalid.sh" "$CC"
fi
