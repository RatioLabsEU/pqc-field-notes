#!/usr/bin/env bash
# NSS against all the Wycheproof ML-KEM vectors, through PK11 (public interface) and through freebl (internal).
# Needs build.sh first. Usage:  run.sh [working directory] [wycheproof clone] > nss.log
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"; COMMON="$HERE/../common"
WORK="${1:-/tmp/code-reading}"; WY="${2:-$HOME/pqc-build/wycheproof}"
R="$WORK/nss-src"; S="$R/nss"; D="$R/dist"; V="$WORK/vectors"; mkdir -p "$V"
OBJ="$(ls -d "$D"/*_OPT.OBJ 2>/dev/null | head -n1)"; L="$OBJ/lib"
[ -f "$L/libnss3.so" ] || { echo "NSS is not built: run build.sh first"; exit 2; }

: >"$V/count.txt"
for P in 512 768 1024; do
    python3 -I "$COMMON/mlkem_full_to_text.py" "$WY/testvectors_v1" "$P" >"$V/mlkem_$P.txt" 2>>"$V/count.txt"
    python3 -I "$COMMON/mlkem_full_to_text.py" "$WY/testvectors_v1" "$P" control >"$V/control_$P.txt" 2>/dev/null
done

echo "# Date: $(date -u '+%d-%m-%Y %H:%M') UTC"
echo "# Machine: $(uname -sm), $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) cores"
echo "# Compiler: $(gcc --version | head -n1)"
echo "# Library: NSS (nss-dev/nss, mirror of hg.mozilla.org) commit $(git -C "$S" rev-parse HEAD), $(git -C "$S" log -1 --format=%ci)," \
     "$(grep -m1 'define NSS_VERSION' "$S/lib/nss/nss.h" | sed 's/#define //')"
echo "#   make all BUILD_OPT=1 USE_64=1 NSS_DISABLE_GTESTS=1 with the system NSPR ($(dpkg-query -W -f='libnspr4-dev ${Version}' libnspr4-dev 2>/dev/null); NSS releases use 4.41)"
echo "#   ML-KEM in freebl: lib/freebl/kyber.c (portable code)"
echo "# Wycheproof: C2SP/wycheproof commit $(git -C "$WY" rev-parse HEAD)"
echo "# Vectors: $(tr '\n' ' ' <"$V/count.txt")"

INC="-I$D/public/nss -I$D/private/nss -I$OBJ/include -I/usr/include/nspr -I$COMMON"
C="-DNSS_COMMIT=\"$(git -C "$S" rev-parse --short=12 HEAD)\""
run_all() {  # $1 = binary
    local B="$1"
    for P in 512 768 1024; do "$B" "$V/mlkem_$P.txt" "$P"; done
    for P in 512 768 1024; do
        echo "   negative control ML-KEM-$P (7 vectors with the result inverted; 7 discrepancies expected):" \
             "$("$B" "$V/control_$P.txt" "$P" | grep -c '^  DISCREPANCY') discrepancies," \
             "$("$B" "$V/control_$P.txt" "$P" | grep '^  DISCREPANCY' | grep -c CONTROL) of them in CONTROL vectors"
    done
}

echo; echo "== NSS through PK11 (public interface): PK11_ImportDERPrivateKeyInfoAndReturnKey, PK11_Encapsulate, PK11_Decapsulate"
gcc -O2 -std=gnu99 $C $INC "$HERE/nss_pk11_adapter.c" -L"$L" -Wl,-rpath,"$L" -lnss3 -lnssutil3 -lplc4 -lplds4 -lnspr4 \
    -o "$WORK/nss_pk11_adapter" 2>"$WORK/nss_pk11_adapter.log" \
  && LD_LIBRARY_PATH="$L" run_all "$WORK/nss_pk11_adapter" || { echo "the PK11 adapter does not build:"; grep -E 'error' "$WORK/nss_pk11_adapter.log" | head -n 12; }

echo; echo "== NSS through freebl (INTERNAL interface, blapi.h): Kyber_NewKey, Kyber_Encapsulate (_test_mode parameter sets), Kyber_Decapsulate"
echo "   Kyber_ functions in libfreebl.a: $(nm "$L/libfreebl.a" 2>/dev/null | grep -c ' T Kyber_')"
gcc -O2 -std=gnu99 $C $INC "$HERE/nss_freebl_adapter.c" "$L/libfreebl.a" -L"$L" -Wl,-rpath,"$L" -lnssutil3 -lplc4 -lplds4 -lnspr4 \
    -lpthread -ldl -o "$WORK/nss_freebl_adapter" 2>"$WORK/nss_freebl_adapter.log" \
  && LD_LIBRARY_PATH="$L" run_all "$WORK/nss_freebl_adapter" || { echo "the freebl adapter does not build:"; grep -E 'error|undefined' "$WORK/nss_freebl_adapter.log" | sort -u | head -n 12; }
