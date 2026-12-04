#!/usr/bin/env bash
# 32-bit ARM: Go (crypto/mlkem, crypto/mldsa) and CIRCL built for GOARCH=arm (GOARM=7) and run with qemu-arm.
# Usage:  bash go_arm.sh > go_arm.log
#
# Neither Go nor CIRCL has 32-bit ARM assembly for ML-KEM, ML-DSA or SHA-3 (Go: sha3_amd64.s, sha3_arm64.s,
# sha3_s390x.s, sha3_loong64.s and sha3_noasm.go; CIRCL: amd64.s and arm64.s): on GOARCH=arm the generic Go runs, with
# 32-bit arithmetic. The programs in go-mldsa/ and go-mlkem/ are the ones in tests/major-libraries, unchanged; they
# read the same text files. CIRCL at commit 31be93db4772.
# Note: those programs do not separate "the adapter did not call" from "the library rejects": they themselves decide on
# seeds whose length is not 64 and on m whose length is not 32 (how many there are is counted below), and they count
# a panic as a rejection.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
. "$(dirname "$0")/common.sh"
vectors
G="$WORK/go"; mkdir -p "$G"
export GOCACHE="$G/cache" GOMODCACHE="$G/mod" GOPATH="$G/path" GOTOOLCHAIN=local GOFLAGS=-mod=mod
CIRCL=v1.6.6-0.20261116231535-31be93db4772
header "Go $(go version | awk '{print $3}') (crypto/mlkem, crypto/mldsa) and CIRCL (cloudflare/circl) $CIRCL"
echo "# Programs: go-mldsa/main.go (ML-DSA verification) and go-mlkem/main.go (ML-KEM), the same as in tests/major-libraries"
echo "# ML-KEM vectors that the Go program does not pass to the library and counts as rejected: seed not 64 bytes $(cat "$VEC"/mlkem_{512,768,1024}.txt | awk -F'|' '$1=="D" && length($4)!=128' | wc -l), m not 32 bytes $(cat "$VEC"/mlkem_{512,768,1024}.txt | awk -F'|' '$1=="E" && length($4)!=64' | wc -l)"
mkdir -p "$VEC/go_control"
for P in 512 768 1024; do ln -sf "../mlkem_control_$P.txt" "$VEC/go_control/mlkem_$P.txt"; done
for P in 44 65 87; do ln -sf "../mldsa_control_$P.txt" "$VEC/go_control/mldsa_$P.txt"; done

for M in go-mldsa go-mlkem; do
    D="$G/$M"; rm -rf "$D"; mkdir -p "$D"; cp "$HERE/$M/main.go" "$D/"
    ( cd "$D" && go mod init arm32/$M >/dev/null 2>&1 && go get github.com/cloudflare/circl@$CIRCL >"$D/_get.log" 2>&1 \
        && go mod tidy >>"$D/_get.log" 2>&1 && GOOS=linux GOARCH=arm GOARM=7 go build -o "$D/prog" . >"$D/_build.log" 2>&1 ) \
      || { echo "== $M: does not build: $(tail -n 3 "$D/_get.log" "$D/_build.log" 2>/dev/null | cut -c1-200)"; continue; }
    echo; echo "== $M: GOOS=linux GOARCH=arm GOARM=7, $(grep -m1 circl "$D/go.mod" | tr -s ' \t' ' '); run with qemu-arm -cpu $CPU_V7"
    echo "   binary: $(file -b "$D/prog" | cut -d, -f1-3)"
    q $CPU_V7 "$D/prog" "$VEC" | tee "$OUT/go_arm-$M.txt"
    s="$(q $CPU_V7 "$D/prog" "$VEC/go_control")"
    echo "   negative control (same files with inverted results; ML-DSA: 2 per parameter set; ML-KEM: 2 per file read, seed, encaps and expanded dk):"
    sed 's/^/      /' <<<"$s"
    echo "      -> $(grep -E '^  (INVALID ACCEPTED|valid rejected|valid fails)' <<<"$s" | grep -c CONTROL) discrepancies in CONTROL vectors, $(grep -E '^  (INVALID ACCEPTED|valid rejected|valid fails)' <<<"$s" | grep -vc CONTROL) in the rest"
done
