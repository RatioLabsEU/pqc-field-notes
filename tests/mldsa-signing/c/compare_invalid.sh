#!/usr/bin/env bash
# Compare across libraries the signatures they produced with the "InvalidPrivateKey" keys (s1 or s2 with a coefficient
# outside [-eta, eta]). Reads the cross-verification files that run.sh leaves in <dir>/<label>_<set>.txt and, for each
# parameter set and vector, prints the sha256 (16 hex digits) of each library's signature. If they are equal, all the
# libraries that sign with the out-of-range coefficient produce the same signature.
#
# Usage:  compare_invalid.sh <directory of the cross-verification files>
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
C="${1:?usage: compare_invalid.sh <directory>}"
for P in 44 65 87; do
    for F in "$C"/*_"$P".txt; do
        [ -f "$F" ] || continue
        L="$(basename "$F" "_$P.txt")"
        # fields: origin|tcId|result|pk|msg|ctx|mu|sig|note ; message mode only (msg other than "-")
        awk -F'|' -v l="$L" -v p="$P" '$3=="invalid" && $9 ~ /InvalidPrivateKey/ && $5 != "-" {print p, $2, l, $8}' "$F"
    done
done | while read -r P T L S; do
    echo "ML-DSA-$P tcId=$T $(printf '%s' "$S" | xxd -r -p | sha256sum | cut -c1-16) $L"
done | sort
