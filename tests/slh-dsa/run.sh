#!/usr/bin/env bash
# Run the NIST ACVP SLH-DSA vectors (FIPS 205; usnistgov/ACVP-Server at 975de31eb83d,
# gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json), and edge cases of our own
# (c/own_cases.c, labelled OWN: they are ours, not NIST's), against SLH-DSA implementations, through their public
# interfaces.
#
# C and C++ libraries (adapters in c/, shared harness c/slhdsa_harness.h):
#
#   sphincsplus  SPHINCS+ reference code, branch bas/fips205 at ef36d20ff358, ref/ (the baseline)
#   openssl      OpenSSL 354f1cf64842 (no HashSLH-DSA)
#   boringssl    BoringSSL 12cb59022ae9 (SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-256f only; signs only with its own
#                randomness: signatures verified, not compared)
#   wolfssl      wolfSSL, development branch at 511ea63482eb, --enable-intelasm --enable-slhdsa=yes,sha2; modes auto,
#                no-avx512, no-avx2
#   liboqs       liboqs 0.16.0 (5a1a854b0dc9), only the 156 SLH-DSA variants, OQS_DIST_BUILD; key generation from the
#                seed and deterministic signing are emulated by feeding the bytes through its public randomness hook
#   botan        Botan 3a5a820fa54e, minimized build with slh_dsa_sha2, slh_dsa_shake and system_rng (no context
#                string, no HashSLH-DSA, no internal interface)
#   leancrypto   leancrypto 1.9.1, default meson build (SHAKE parameter sets only)
#
# What runs: keyGen and sigVer on the 12 parameter sets; sigGen on the sets in SIGGEN_SETS (default: the six "f" sets
# plus SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s; signing with the "s" sets is slow); the OWN cases: sigVer on the 12
# sets and sigGen on the SIGGEN_SETS. The OWN cases are generated with the reference code and the key of the first
# ACVP keyGen vector of each set.
#
# Builds, under $WORK/slh-dsa/c/libs, with their output in $WORK/slh-dsa/c/build.log: OpenSSL and BoringSSL with the
# options of ../major-libraries/run.sh (if that script has already built them under $WORK/major-libraries, at the same
# commit, with the same options and with a clean tree, their libcrypto.a is copied instead); wolfSSL, liboqs and Botan
# with the SLH-DSA options above (they differ from the ML-DSA builds of ../major-libraries/run.sh); leancrypto 1.9.1.
#
# Other languages: see languages.sh.
#
# Needs, for the C libraries: Linux x86_64, git, curl, python3 with venv, gcc, g++, cmake, make, perl, autoconf,
# automake and libtool (meson and ninja are installed in a virtual environment). Everything is downloaded and built
# under $WORK. Nothing is installed system-wide.
#
# Usage:  ./run.sh [sphincsplus] [openssl] [boringssl] [wolfssl] [liboqs] [botan] [leancrypto] [language ...]
#         (no arguments: all of them)        set WORK=/some/dir to choose the working directory
# Environment variables of the C part:
#   SIGGEN_SETS    parameter sets on which sigGen (ACVP and OWN) runs (default above)
#   SIGGEN_ONLY=1  run only sigGen (ACVP and OWN), on the SIGGEN_SETS: a second pass for more "s" sets
#   WOLF_MODES     wolfSSL modes (default: auto no-avx512 no-avx2)
#   OUT_DIR        where the full output of each test program is kept (default: $WORK/slh-dsa/c/out)
# results/c-libraries.log comes from a run of the C part with the defaults (sphincsplus openssl boringssl wolfssl liboqs
# botan leancrypto); results/c-libraries-s.log from a second pass that signs with the other four "s" sets:
#   SIGGEN_ONLY=1 WOLF_MODES=auto OUT_DIR=$HOME/pqc-field-notes-work/slh-dsa/c/out_s \
#   SIGGEN_SETS="SLH-DSA-SHA2-192s SLH-DSA-SHAKE-192s SLH-DSA-SHA2-256s SLH-DSA-SHAKE-256s" \
#   ./run.sh openssl wolfssl leancrypto botan liboqs sphincsplus
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-$HOME/pqc-field-notes-work}"
W="$WORK/slh-dsa"
mkdir -p "$W"

fetch() { # url dir ref
    [ -d "$2/.git" ] && return 0
    git clone --quiet "$1" "$2" && git -C "$2" -c advice.detachedHead=false checkout --quiet "$3"
}

# ---------------------------------------------------------------------------------------------------------------------
# C and C++ libraries. Work directory $W/c: ACVP files (acvp/), vectors as text (vectors/), libraries (libs/), test
# programs (bin/) and the full output of each program (out/).
C_ALL="sphincsplus openssl boringssl wolfssl liboqs botan leancrypto"
ACVP_COMMIT=975de31eb83d87039ec88934fdc47d8c312b892d
C_OPENSSL_COMMIT=354f1cf64842dc03f30a97a3a4fd8a7b48e40807
C_BORINGSSL_COMMIT=12cb59022ae9cc34561113903cdee28ff3bdce17
C_WOLFSSL_COMMIT=511ea63482eb3e3a226f0ce05ae595e6e35e5f4d   # the ML-DSA commit of ../major-libraries/run.sh
C_LIBOQS_COMMIT=5a1a854b0dc9f2141bdc771c555ee60c37950183    # tag 0.16.0
C_BOTAN_COMMIT=3a5a820fa54e259bb5f7656cbe9604fad8fa4bbd
C_SPX_COMMIT=ef36d20ff3588324ad69f844507b8217f008f35a       # sphincsplus, branch bas/fips205
C_LEANCRYPTO=1.9.1
ML="$WORK/major-libraries"        # builds made by ../major-libraries/run.sh, reused for OpenSSL and BoringSSL
CW="$W/c"; CL="$CW/libs"; CX="$CW/bin"; CT="$CW/vectors"; CA="$CW/acvp"; CO="${OUT_DIR:-$CW/out}"
SPX="$CW/sphincsplus-fips205/ref"
C_SETS="SLH-DSA-SHA2-128s SLH-DSA-SHAKE-128s SLH-DSA-SHA2-128f SLH-DSA-SHAKE-128f SLH-DSA-SHA2-192s SLH-DSA-SHAKE-192s
SLH-DSA-SHA2-192f SLH-DSA-SHAKE-192f SLH-DSA-SHA2-256s SLH-DSA-SHAKE-256s SLH-DSA-SHA2-256f SLH-DSA-SHAKE-256f"
SIGGEN_SETS="${SIGGEN_SETS:-SLH-DSA-SHA2-128f SLH-DSA-SHAKE-128f SLH-DSA-SHA2-192f SLH-DSA-SHAKE-192f SLH-DSA-SHA2-256f SLH-DSA-SHAKE-256f SLH-DSA-SHA2-128s SLH-DSA-SHAKE-128s}"

c_fetch_commit() { # url dir full-commit: shallow fetch of a single commit (for large repositories)
    [ -d "$2/.git" ] && return 0
    mkdir -p "$2" && git -C "$2" init -q && git -C "$2" remote add origin "$1" && git -C "$2" fetch -q --depth 1 origin "$3" \
        && git -C "$2" -c advice.detachedHead=false checkout -q FETCH_HEAD
}
# c_clean <tree> <library>: 0 if no tracked file has changed and the library is newer than every tracked file.
c_clean() {
    [ -f "$2" ] || return 1
    [ -z "$(git -C "$1" status --porcelain --untracked-files=no 2>/dev/null)" ] || return 1
    local newest; newest=$(git -C "$1" ls-files -z | (cd "$1" && xargs -0 stat -c %Y 2>/dev/null) | sort -n | tail -1)
    [ -n "$newest" ] && [ "$(stat -c %Y "$2")" -gt "$newest" ]
}
c_build_fail() { echo "   test program does not build:"; grep -m5 -E 'error|undefined' "$1" | cut -c1-200 | sed 's/^/     /'; }
# Source files of the sphincsplus reference code for one parameter set (sphincs-sha2-128s, ...), "simple" variant.
c_spx_sources() {
    local h s F=""
    case "$1" in *shake*) h="fips202.c hash_shake.c thash_shake_simple.c" ;; *) h="sha2.c hash_sha2.c thash_sha2_simple.c" ;; esac
    for s in address.c randombytes.c merkle.c wots.c wotsx1.c utils.c utilsx1.c fors.c sign.c $h; do F="$F $SPX/$s"; done
    echo "$F"
}
c_spx_params() { echo "$1" | sed 's/^SLH-DSA-/sphincs-/' | tr 'A-Z' 'a-z'; }

# ---- builds (output appended to $CW/build.log) ----------------------------------------------------------------------
c_build_openssl() {
    local S="$ML/openssl"
    echo "== OpenSSL"
    if [ ! -f "$CL/openssl/libcrypto.a" ]; then
        if [ "$(git -C "$S" rev-parse HEAD 2>/dev/null)" = "$C_OPENSSL_COMMIT" ] && c_clean "$S" "$S/libcrypto.a" \
           && grep -A4 '"perlargv"' "$S/configdata.pm" | tr -d ' \n' | grep -q '"no-shared","no-tests","no-docs"\]'; then
            mkdir -p "$CL/openssl" && cp "$S/libcrypto.a" "$CL/openssl/" && cp -r "$S/include" "$CL/openssl/"
            echo "   copied from $S ($C_OPENSSL_COMMIT, clean tree, options no-shared no-tests no-docs)"
        else
            S="$CL/openssl-src"; c_fetch_commit https://github.com/openssl/openssl.git "$S" "$C_OPENSSL_COMMIT"
            ( cd "$S" && ./Configure no-shared no-tests no-docs >_configure.log 2>&1 && make -j"$(nproc)" build_generated libcrypto.a >_make.log 2>&1 ) \
                && mkdir -p "$CL/openssl" && cp "$S/libcrypto.a" "$CL/openssl/" && cp -r "$S/include" "$CL/openssl/" && echo "   built in $S"
        fi
    fi
    sha256sum "$CL/openssl/libcrypto.a" 2>/dev/null | cut -c1-16 | sed 's/^/   sha256 libcrypto.a: /'
}
c_build_boringssl() {
    local S="$ML/boringssl" L
    echo "== BoringSSL"
    if [ ! -f "$CL/boringssl/libcrypto.a" ]; then
        L="$(find "$S/_build" -name libcrypto.a 2>/dev/null | head -1)"
        if [ "$(git -C "$S" rev-parse HEAD 2>/dev/null)" = "$C_BORINGSSL_COMMIT" ] && [ -n "$L" ] && c_clean "$S" "$L" \
           && grep -q 'CMAKE_BUILD_TYPE:STRING=Release' "$S/_build/CMakeCache.txt"; then
            mkdir -p "$CL/boringssl" && cp "$L" "$CL/boringssl/" && cp -r "$S/include" "$CL/boringssl/"
            echo "   copied from $S ($C_BORINGSSL_COMMIT, clean tree, Release)"
        else
            S="$CL/boringssl-src"; c_fetch_commit https://github.com/google/boringssl.git "$S" "$C_BORINGSSL_COMMIT"
            { cmake -S "$S" -B "$S/_build" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF >"$S/_cmake.log" 2>&1 \
              && cmake --build "$S/_build" -j"$(nproc)" --target crypto >"$S/_make.log" 2>&1; } \
                && mkdir -p "$CL/boringssl" && cp "$(find "$S/_build" -name libcrypto.a | head -1)" "$CL/boringssl/" && cp -r "$S/include" "$CL/boringssl/" \
                && echo "   built in $S"
        fi
    fi
    sha256sum "$CL/boringssl/libcrypto.a" 2>/dev/null | cut -c1-16 | sed 's/^/   sha256 libcrypto.a: /'
}
# wolfSSL with all 12 SLH-DSA parameter sets (yes,sha2 adds the SHA2 ones), static.
c_build_wolfssl() {
    local S="$CL/wolfssl-src"
    echo "== wolfSSL"
    if [ ! -f "$CL/wolfssl/lib/libwolfssl.a" ]; then
        c_fetch_commit https://github.com/wolfSSL/wolfssl.git "$S" "$C_WOLFSSL_COMMIT"
        ( cd "$S" && ./autogen.sh >_autogen.log 2>&1 && ./configure --enable-intelasm --enable-slhdsa=yes,sha2 --enable-sha3 \
              --enable-shake128 --enable-shake256 --enable-static --disable-shared --disable-examples --disable-crypttests \
              --prefix="$CL/wolfssl" >_configure.log 2>&1 && make -j"$(nproc)" install >_make.log 2>&1 ) \
          || echo "   does not build: $(grep -m3 -i error "$S/_configure.log" "$S/_make.log" | cut -c1-200)"
    fi
    echo "   $(git -C "$S" log -1 --format='%h %cs'); options.h: $(grep -ow 'WOLFSSL_HAVE_SLHDSA\|WOLFSSL_SLHDSA_SHA2\|USE_INTEL_SPEEDUP\|WOLFSSL_SHAKE128\|WOLFSSL_SHAKE256' "$CL/wolfssl/include/wolfssl/options.h" 2>/dev/null | sort -u | tr '\n' ' ')"
}
# liboqs 0.16.0: only the SLH-DSA algorithms (OQS_MINIMAL_BUILD), OQS_DIST_BUILD, static.
c_build_liboqs() {
    local S="$CL/liboqs-src" B="$CL/liboqs-src/_build" LIST
    echo "== liboqs 0.16.0"
    if [ ! -f "$B/lib/liboqs.a" ]; then
        c_fetch_commit https://github.com/open-quantum-safe/liboqs.git "$S" "$C_LIBOQS_COMMIT"
        LIST=$(grep -o '#define OQS_SIG_alg_slh_dsa_[a-z0-9_]*' "$S/src/sig/sig.h" | sed 's/#define OQS_SIG_alg_/SIG_/' | tr '\n' ';' | sed 's/;$//')
        echo "   $(echo "$LIST" | tr ';' '\n' | wc -l) SLH-DSA algorithms in OQS_MINIMAL_BUILD"
        { cmake -S "$S" -B "$B" -DCMAKE_BUILD_TYPE=Release -DBUILD_SHARED_LIBS=OFF -DOQS_BUILD_ONLY_LIB=ON -DOQS_USE_OPENSSL=OFF \
              -DOQS_DIST_BUILD=ON -DOQS_MINIMAL_BUILD="$LIST" >"$S/_cmake.log" 2>&1 && cmake --build "$B" -j"$(nproc)" >"$S/_make.log" 2>&1; } \
          || echo "   does not build: $(grep -m3 -i error "$S/_cmake.log" "$S/_make.log" | cut -c1-200)"
    fi
    echo "   $(git -C "$S" log -1 --format='%h %cs'); $(grep -m1 OQS_VERSION_TEXT "$B/include/oqs/oqsconfig.h"); $(grep -c 'OQS_ENABLE_SIG_slh_dsa_[a-z0-9_]* 1' "$B/include/oqs/oqsconfig.h") SLH-DSA algorithms enabled"
}
# Botan: --minimized-build with the modules slh_dsa_sha2, slh_dsa_shake and system_rng, static.
c_build_botan() {
    local S="$CL/botan-src"
    echo "== Botan"
    if [ -z "$(ls "$S"/libbotan-*.a 2>/dev/null)" ]; then
        c_fetch_commit https://github.com/randombit/botan.git "$S" "$C_BOTAN_COMMIT"
        ( cd "$S" && python3 configure.py --minimized-build --enable-modules=slh_dsa_sha2,slh_dsa_shake,system_rng \
              --disable-shared-library --without-documentation --build-targets=static >_configure.log 2>&1 && make -j"$(nproc)" >_make.log 2>&1 ) \
          || echo "   does not build: $(tail -n 3 "$S/_configure.log" "$S/_make.log" | cut -c1-200)"
    fi
    echo "   $(git -C "$S" log -1 --format='%h %cs'); $(grep -o 'BOTAN_HAS_SLH_DSA_WITH_[A-Z0-9]*' "$S/build/build.h" 2>/dev/null | sort -u | tr '\n' ' ')"
}
# leancrypto 1.9.1 (tag v1.9.1, the same as ../c-libraries/run.sh): meson, static, default options (which include the
# AVX2 SLH-DSA code, chosen at run time). Meson and ninja go in a virtual environment inside $CW.
c_build_leancrypto() {
    local S="$CW/leancrypto-$C_LEANCRYPTO" I="$CL/leancrypto" F="$CW/sources"
    echo "== leancrypto $C_LEANCRYPTO"
    mkdir -p "$F"
    [ -f "$F/leancrypto-$C_LEANCRYPTO.tar.gz" ] || curl -sSfL -o "$F/leancrypto-$C_LEANCRYPTO.tar.gz" "https://github.com/smuellerDD/leancrypto/archive/refs/tags/v$C_LEANCRYPTO.tar.gz"
    [ -d "$S" ] || tar xzf "$F/leancrypto-$C_LEANCRYPTO.tar.gz" -C "$CW"
    echo "   sha256 of the v$C_LEANCRYPTO tarball: $(sha256sum "$F/leancrypto-$C_LEANCRYPTO.tar.gz" | cut -c1-64)"
    if [ -z "$(find "$I" -name libleancrypto.a 2>/dev/null | head -1)" ]; then
        [ -x "$CW/venv/bin/meson" ] || { python3 -m venv "$CW/venv" && "$CW/venv/bin/pip" -q --disable-pip-version-check install meson ninja; }
        ( export PATH="$CW/venv/bin:$PATH"; cd "$S" && meson setup "$CW/lc-build" --prefix="$I" -Ddefault_library=static -Dapps=disabled >"$CW/_lc_setup.log" 2>&1 \
          && ninja -C "$CW/lc-build" libleancrypto.a libleancrypto-raw.a libleancrypto-fips.a >"$CW/_lc_build.log" 2>&1 \
          && meson install -C "$CW/lc-build" --no-rebuild --tags devel >"$CW/_lc_inst.log" 2>&1 ) \
          || echo "   does not build (see $CW/_lc_*.log): $(grep -m3 -i error "$CW"/_lc_*.log | cut -c1-200)"
    fi
    echo "   $(find "$I" -name libleancrypto.a | head -1)"
}
# sphincsplus, branch bas/fips205: not built separately; each test program builds ref/ with the adapter.
c_build_sphincsplus() {
    local S="$CW/sphincsplus-fips205"
    echo "== sphincsplus bas/fips205"
    fetch https://github.com/sphincs/sphincsplus.git "$S" "$C_SPX_COMMIT"
    echo "   $(git -C "$S" log -1 --format='%H %cs') (pinned: $C_SPX_COMMIT)"
}

# ACVP: sparse checkout of the three SLH-DSA directories at the pinned commit.
c_fetch_acvp() {
    [ -d "$CA/.git" ] && return 0
    git clone -q --filter=blob:none --no-checkout https://github.com/usnistgov/ACVP-Server.git "$CA" \
        && git -C "$CA" sparse-checkout init --cone \
        && git -C "$CA" sparse-checkout set gen-val/json-files/SLH-DSA-keyGen-FIPS205 \
               gen-val/json-files/SLH-DSA-sigGen-FIPS205 gen-val/json-files/SLH-DSA-sigVer-FIPS205 \
        && git -C "$CA" -c advice.detachedHead=false checkout -q "$ACVP_COMMIT"
}

# ---- running ---------------------------------------------------------------------------------------------------------
# c_summary <file>: summary lines as they are; discrepancies grouped by reason, with the list of tcIds.
c_summary() {
    grep -v '^  \|^Error -[0-9]* at ' "$1"
    grep '^  [A-Za-z(]' "$1" | grep -v '^  EVP check' | awk '{
        l=$0; id=""; if (match(l, /tcId=[^ ]*/)) { id=substr(l, RSTART+5, RLENGTH-5); sub(/tcId=[^ ]* */, "", l) }
        gsub(/ tg=[0-9]+/, "", l); n[l]++; if (n[l] <= 12) ids[l]=ids[l] " " id; else if (n[l] == 13) ids[l]=ids[l] " ..." }
        END { for (k in n) printf "%6d %s   [tcId:%s]\n", n[k], substr(k, 1, 190), ids[k] }' | sort -rn
    grep -c '^  EVP check' "$1" | sed 's/^/   EVP checks that agree: /' | grep -v ': 0$'
    return 0
}
# c_test <name> <program> [options]: runs the program on each parameter set and kind; output kept in $CO/<name>.out
c_test() {
    local N="$1" P="$2" J S0; shift 2
    S0=$(date +%s)
    : >"$CO/$N.out"
    for J in $C_SETS; do
        if [ "${SIGGEN_ONLY:-0}" != 1 ]; then
            "$P" "$CT/$J.txt" kg,sv "$@" >>"$CO/$N.out" 2>&1
            "$P" "$CT/own_$J.txt" sv "$@" >>"$CO/$N.out" 2>&1
        fi
        case " $SIGGEN_SETS " in *" $J "*)
            "$P" "$CT/$J.txt" sg "$@" >>"$CO/$N.out" 2>&1
            "$P" "$CT/own_$J.txt" sg "$@" >>"$CO/$N.out" 2>&1 ;;
        esac
    done
    c_summary "$CO/$N.out"
    echo "   (total time: $(( $(date +%s) - S0 )) s)"
}

# c_prepare <arguments of this run>: builds what the requested libraries need (and the reference code, which makes the
# OWN cases), prints the header, converts the vectors and generates the OWN cases. Runs once, before the first library.
c_prepare() {
    local X J P K
    mkdir -p "$CL" "$CX" "$CT" "$CO"
    echo "# Building what is needed; the output goes to $CW/build.log"
    {
        for X in openssl boringssl wolfssl liboqs botan leancrypto; do
            case " $* " in *" $X "*) "c_build_$X" ;; esac
        done
        c_build_sphincsplus
        echo "== build step finished: $(date -u '+%d-%m-%Y %H:%M') UTC"
    } >>"$CW/build.log" 2>&1
    c_fetch_acvp || echo "# could not fetch the ACVP vectors"

    echo "# SLH-DSA (FIPS 205) in C and C++ libraries. Log written on $(date -u '+%d-%m-%Y %H:%M') UTC."
    echo "# Machine: $(uname -srm); $(gcc --version | head -1); $(nproc) cores; load: $(cut -d' ' -f1-3 /proc/loadavg)"
    echo "# CPU: $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2- | sed 's/^ *//'); $(grep -m1 '^flags' /proc/cpuinfo | grep -ow 'avx2\|avx512f\|avx512bw\|sha_ni' | sort -u | tr '\n' ' ')"
    echo "# Vectors: usnistgov/ACVP-Server $(git -C "$CA" log -1 --format='%H (%cs)'), gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json"
    [ "$(git -C "$CA" rev-parse HEAD)" = "$ACVP_COMMIT" ] || echo "# WARNING: the ACVP commit is not the pinned one ($ACVP_COMMIT)"
    echo "# sigGen is run only with: $SIGGEN_SETS"
    echo "# Discrepancies: \"INVALID ACCEPTED\" (accepts what it should reject), \"valid rejected\", \"SIGNATURE DIFFERS\" (gives a"
    echo "# different result), \"KEY DIFFERS\", \"SIGNING ERROR\", \"SIGNED WHAT IT SHOULD REFUSE\", \"RANDOM SIGNATURE DOES NOT VERIFY\"."
    echo "# The \"OWN\" vectors are edge cases of our own (c/own_cases.c), not NIST's."

    echo; echo "########## Vectors"
    python3 -I "$HERE/c/acvp_to_text.py" "$CA/gen-val/json-files" "$CT" | sed 's/^/   /'
    # OWN cases: with the key of the first keyGen vector of each set, signed with the sphincsplus reference code.
    for J in $C_SETS; do
        [ -s "$CT/own_$J.txt" ] && continue
        P=$(c_spx_params "$J")
        gcc -O2 -w -DPARAMS="$P" -I"$SPX" "$HERE/c/own_cases.c" $(c_spx_sources "$P") -o "$CX/own_$P" 2>"$CX/own.log" || { c_build_fail "$CX/own.log"; continue; }
        K=$(grep -m1 '^kg|' "$CT/$J.txt")
        "$CX/own_$P" "$J" "$(echo "$K" | cut -d'|' -f9)" "$(echo "$K" | cut -d'|' -f10)" >"$CT/own_$J.txt" || echo "   OWN cases of $J: failed"
    done
    echo "   own cases: $(cat "$CT"/own_*.txt | wc -l) lines in $(ls "$CT"/own_*.txt | wc -l) parameter sets"
}

c_sphincsplus() {
    local J P
    echo "########## sphincsplus (reference code, branch bas/fips205 $(git -C "$SPX/.." log -1 --format='%h %cs'), ref/, baseline)"
    : >"$CO/sphincsplus.out"
    for J in $C_SETS; do
        P=$(c_spx_params "$J")
        gcc -O2 -w -DPARAMS="$P" -I"$SPX" -I"$HERE/c" "$HERE/c/slhdsa_sphincsplus.c" $(c_spx_sources "$P") -o "$CX/spx_$P" 2>"$CX/spx.log" || { c_build_fail "$CX/spx.log"; continue; }
        C_SETS="$J" c_test "spx_$P" "$CX/spx_$P" | grep -v '^   (total time' >>"$CO/sphincsplus.out"
    done
    cat "$CO/sphincsplus.out"
}
c_openssl() {
    echo "########## OpenSSL ${C_OPENSSL_COMMIT:0:12} (build options of ../major-libraries/run.sh: no-shared no-tests no-docs)"
    gcc -O2 -w -I"$CL/openssl/include" -I"$HERE/c" "$HERE/c/slhdsa_openssl.c" "$CL/openssl/libcrypto.a" -ldl -lpthread -o "$CX/openssl" 2>"$CX/openssl.log" \
        && c_test openssl "$CX/openssl" || c_build_fail "$CX/openssl.log"
}
c_boringssl() {
    echo "########## BoringSSL ${C_BORINGSSL_COMMIT:0:12} (build options of ../major-libraries/run.sh: Release, with assembly)"
    g++ -O2 -w -std=c++17 -I"$CL/boringssl/include" -I"$HERE/c" "$HERE/c/slhdsa_boringssl.cc" "$CL/boringssl/libcrypto.a" -lpthread -o "$CX/boringssl" 2>"$CX/boringssl.log" \
        && c_test boringssl "$CX/boringssl" || c_build_fail "$CX/boringssl.log"
}
c_wolfssl() {
    local M
    echo "########## wolfSSL $(git -C "$CL/wolfssl-src" log -1 --format='%h %cs') (--enable-intelasm --enable-slhdsa=yes,sha2)"
    if gcc -O2 -w -I"$CL/wolfssl/include" -I"$HERE/c" "$HERE/c/slhdsa_wolfssl.c" "$CL/wolfssl/lib/libwolfssl.a" -lm -lpthread -o "$CX/wolfssl" 2>"$CX/wolfssl.log"; then
        for M in ${WOLF_MODES:-auto no-avx512 no-avx2}; do echo "#### mode $M"; c_test "wolfssl_$M" "$CX/wolfssl" "$M"; done
    else c_build_fail "$CX/wolfssl.log"; fi
}
c_liboqs() {
    local B="$CL/liboqs-src/_build"
    echo "########## liboqs $(grep -m1 OQS_VERSION_TEXT "$B/include/oqs/oqsconfig.h" | cut -d'"' -f2) ($(git -C "$CL/liboqs-src" log -1 --format='%h %cs'), OQS_DIST_BUILD, SLH-DSA only)"
    gcc -O2 -w -I"$B/include" -I"$HERE/c" "$HERE/c/slhdsa_liboqs.c" "$B/lib/liboqs.a" -lm -lpthread -o "$CX/liboqs" 2>"$CX/liboqs.log" \
        && c_test liboqs "$CX/liboqs" || c_build_fail "$CX/liboqs.log"
}
c_botan() {
    local S="$CL/botan-src"
    echo "########## Botan $(git -C "$S" log -1 --format='%h %cs') (--minimized-build, modules slh_dsa_sha2 slh_dsa_shake system_rng)"
    g++ -O2 -w -std=c++20 -I"$S/build/include/public" -I"$HERE/c" "$HERE/c/slhdsa_botan.cpp" "$(ls "$S"/libbotan-*.a | head -1)" -lpthread -o "$CX/botan" 2>"$CX/botan.log" \
        && c_test botan "$CX/botan" || c_build_fail "$CX/botan.log"
}
c_leancrypto() {
    local I="$CL/leancrypto" LIB
    LIB=$(find "$I" -name libleancrypto.a 2>/dev/null | head -1)
    echo "########## leancrypto $C_LEANCRYPTO (tag v$C_LEANCRYPTO, meson with default options, static)"
    echo "   (the default build, debug=true, writes \"Error -NN at file:function:line\" on every rejection; they are counted at the end)"
    if gcc -O2 -w -I"$I/include" -I"$HERE/c" "$HERE/c/slhdsa_leancrypto.c" "$LIB" -lpthread -o "$CX/leancrypto" 2>"$CX/leancrypto.log"; then
        c_test leancrypto "$CX/leancrypto"
        echo "   rejection traces from the library by source file:"
        grep -o '^Error -[0-9]* at [^:]*' "$CO/leancrypto.out" | sed 's#\.\./leancrypto-[0-9.]*/##' | sort | uniq -c | sed 's/^/     /'
    else c_build_fail "$CX/leancrypto.log"; fi
}

# ---------------------------------------------------------------------------------------------------------------------
# Other languages: languages.sh defines LANG_ALL and one function lang_<argument> per argument.
[ -f "$HERE/languages.sh" ] && . "$HERE/languages.sh"

[ $# -eq 0 ] && set -- $C_ALL ${LANG_ALL:-}
C_RAN=0
for X in "$@"; do
    case "$X" in
        sphincsplus|openssl|boringssl|wolfssl|liboqs|botan|leancrypto)
            [ "$C_RAN" = 1 ] || c_prepare "$@"
            C_RAN=1
            echo
            "c_$X" ;;
        *)
            f="lang_${X//-/_}"
            if declare -F "$f" >/dev/null; then ( "$f" ); else echo "unknown: $X"; fi ;;
    esac
done
[ "$C_RAN" = 1 ] && { echo; echo "# end: $(date -u '+%d-%m-%Y %H:%M') UTC"; }
exit 0
