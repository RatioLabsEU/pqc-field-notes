#!/usr/bin/env bash
# Run the Wycheproof ML-KEM and ML-DSA vectors, and a stand-alone reproducer, against libgcrypt releases built from
# the signed tarballs of gnupg.org.
#
# Needs: git, curl, gpg, gcc, make, bzip2, python3. Everything is downloaded and built under $WORK. Nothing is
# installed system-wide.
#
# Usage:  ./run.sh [versions...]          (no arguments: 1.11.3 1.12.2 1.12.4 1.12.5)
#         set WORK=/some/dir to choose the working directory
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-$HOME/pqc-field-notes-work}"
WYCHEPROOF_COMMIT=c0cfeee06548
GPG_ERROR_VERSION="${GPG_ERROR_VERSION:-1.62}"
U=https://gnupg.org/ftp/gcrypt
W="$WORK/libgcrypt"; V="$W/vectors"; F="$W/sources"
mkdir -p "$W" "$V" "$F"
export GNUPGHOME="$W/gnupg"; mkdir -p -m 700 "$GNUPGHOME"
[ $# -eq 0 ] && set -- 1.11.3 1.12.2 1.12.4 1.12.5

if [ ! -d "$WORK/wycheproof-$WYCHEPROOF_COMMIT/.git" ]; then
    git clone --quiet https://github.com/C2SP/wycheproof.git "$WORK/wycheproof-$WYCHEPROOF_COMMIT" \
      && git -C "$WORK/wycheproof-$WYCHEPROOF_COMMIT" -c advice.detachedHead=false checkout --quiet "$WYCHEPROOF_COMMIT" || exit 2
fi
T="$WORK/wycheproof-$WYCHEPROOF_COMMIT/testvectors_v1"
for P in 512 768 1024; do python3 "$HERE/mlkem_to_text.py" "$T" "$P" >"$V/mlkem_$P.txt"; done
for P in 44 65 87; do python3 "$HERE/wycheproof_to_text.py" "$T/mldsa_${P}_verify_test.json" >"$V/mldsa_$P.txt"; done
for P in 44 65 87; do for K in seed noseed; do
    python3 -I "$HERE/sign_to_text.py" "$T/mldsa_${P}_sign_${K}_test.json" >"$V/sign_${P}_$K.txt"
done; done
# how many of the valid ML-DSA vectors have an empty context, and how many of those an empty message too
count() { awk -F'|' '$2 == "valid" { v++; if ($5 == "") { c++; if ($4 == "") m++ } } END { printf "%d valid, %d with an empty context, %d of those with an empty message", v, c, m }' "$1"; }

# Summary: the total lines as they are, and the detail lines grouped by vector comment.
summary() { grep -v '^  ' "$1"; grep '^  ' "$1" | sed 's/tcId=[0-9]*//' | sort | uniq -c | sort -rn | cut -c1-170; }

# Download a release tarball and its signature, and stop unless the signature verifies.
fetch() { # fetch <directory on the server> <name-version>
    ( cd "$F" && { [ -f "$2.tar.bz2" ] || curl -sSfO "$U/$1/$2.tar.bz2"; } \
              && { [ -f "$2.tar.bz2.sig" ] || curl -sSfO "$U/$1/$2.tar.bz2.sig"; } ) || { echo "   cannot download $2"; return 1; }
    echo "   sha256 $(cd "$F" && sha256sum "$2.tar.bz2")"
    gpg --batch --verify "$F/$2.tar.bz2.sig" "$F/$2.tar.bz2" >"$W/_sig.log" 2>&1 || { echo "   signature NOT verified"; return 1; }
    echo "   $(grep -m1 'Good signature' "$W/_sig.log" | sed 's/^gpg: //')"
    [ -d "$W/$2" ] || tar xjf "$F/$2.tar.bz2" -C "$W"
}

echo "Wycheproof $WYCHEPROOF_COMMIT"
echo "Machine: $(uname -srm); $(gcc --version | head -1)"
echo "Vectors: $(wc -l <"$V/mlkem_512.txt") / $(wc -l <"$V/mlkem_768.txt") / $(wc -l <"$V/mlkem_1024.txt") ML-KEM lines, $(wc -l <"$V/mldsa_44.txt") / $(wc -l <"$V/mldsa_65.txt") / $(wc -l <"$V/mldsa_87.txt") ML-DSA lines"
for P in 44 65 87; do echo "ML-DSA-$P vectors: $(count "$V/mldsa_$P.txt")"; done
curl -sSf https://gnupg.org/signature_key.asc -o "$F/gnupg-signature-keys.asc" && gpg --batch --quiet --import "$F/gnupg-signature-keys.asc" 2>/dev/null

if [ ! -f "$W/inst/lib/libgpg-error.a" ]; then
    echo; echo "== libgpg-error $GPG_ERROR_VERSION"
    fetch libgpg-error "libgpg-error-$GPG_ERROR_VERSION" || exit 2
    ( cd "$W/libgpg-error-$GPG_ERROR_VERSION" && ./configure --prefix="$W/inst" --enable-static --disable-shared --disable-doc --disable-nls >"$W/_gpgerror_conf.log" 2>&1 \
      && make -j"$(nproc)" >"$W/_gpgerror_make.log" 2>&1 && make install >>"$W/_gpgerror_make.log" 2>&1 ) || { echo "   does not build (see $W/_gpgerror_*.log)"; exit 2; }
fi

for VER in "$@"; do
    echo; echo "########## libgcrypt $VER"
    fetch libgcrypt "libgcrypt-$VER" || continue
    I="$W/inst-$VER"
    if [ ! -f "$I/lib/libgcrypt.a" ]; then
        ( cd "$W/libgcrypt-$VER" && GPGRT_CONFIG="$W/inst/bin/gpgrt-config" ./configure --prefix="$I" --with-libgpg-error-prefix="$W/inst" \
              --enable-static --disable-shared --disable-doc >"$W/_conf-$VER.log" 2>&1 \
          && make -j"$(nproc)" >"$W/_make-$VER.log" 2>&1 && make install >>"$W/_make-$VER.log" 2>&1 ) || { echo "   does not build (see $W/_*-$VER.log)"; continue; }
    fi
    L="$I/lib/libgcrypt.a $W/inst/lib/libgpg-error.a"; INC="-I$I/include -I$W/inst/include -I$HERE"
    export GCRY_NAME="libgcrypt $VER"

    echo "-- ML-KEM"
    gcc -O2 -Wall $INC "$HERE/mlkem_libgcrypt.c" $L -o "$W/_mk-$VER" || continue
    for P in 512 768 1024; do "$W/_mk-$VER" "$V/mlkem_$P.txt" "$P"; done >"$W/_mk-$VER.out" 2>&1
    summary "$W/_mk-$VER.out"

    grep -q GCRY_PK_MLDSA "$I/include/gcrypt.h" || { echo "-- ML-DSA: not in this version"; continue; }
    echo "-- reproducer (poc.c)"
    gcc -O2 -Wall $INC "$HERE/poc.c" $L -o "$W/_poc-$VER" && "$W/_poc-$VER" | sed 's/^/   /'

    gcc -O2 -Wall $INC "$HERE/mldsa_libgcrypt.c" $L -o "$W/_md-$VER" || continue
    for M in plain no-prefix; do
        echo "-- ML-DSA verification, MODE=$M"
        for P in 44 65 87; do MODE=$M "$W/_md-$VER" "$V/mldsa_$P.txt" "$P"; done >"$W/_md-$VER-$M.out" 2>&1
        summary "$W/_md-$VER-$M.out"
    done
    gcc -O2 -Wall $INC "$HERE/sign_libgcrypt.c" $L -o "$W/_sg-$VER" || continue
    for M in plain no-prefix; do
        echo "-- ML-DSA signing, MODE=$M"
        for P in 44 65 87; do for K in seed noseed; do MODE=$M "$W/_sg-$VER" "$V/sign_${P}_$K.txt" "$P"; done; done >"$W/_sg-$VER-$M.out" 2>&1
        grep -v '^  ' "$W/_sg-$VER-$M.out"
        grep '^  INVALID ACCEPTED\|^  signature differs\|^  public key differs' "$W/_sg-$VER-$M.out" | cut -c1-170
        grep '^  valid rejected' "$W/_sg-$VER-$M.out" | sed 's/.* | /  valid rejected, reason: /' | sort | uniq -c
    done
    echo "-- ML-DSA-44, signing and verifying an empty message (empty_message.c)"
    gcc -O2 -Wall $INC "$HERE/empty_message.c" $L -o "$W/_em-$VER" && "$W/_em-$VER" | sed 's/^/   /'
done
