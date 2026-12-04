#!/usr/bin/env bash
# 32-bit ARM: shared variables and functions. Each implementation's script loads it with
#   . "$(dirname "$0")/common.sh"
# Meant for Linux x86_64 with gcc-arm-linux-gnueabihf and qemu-user. Everything is written under $WORK.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"   # harnesses, adapters and converters live here
WORK="${WORK:-/tmp/arm32}"
WY="${WY:-$HOME/pqc-build/wycheproof}"       # clone of C2SP/wycheproof at 65ca494727a5 (read only)
SRC="$WORK/src"; BLD="$WORK/build"; VEC="$WORK/vec"; OUT="$WORK/out"
mkdir -p "$SRC" "$BLD" "$VEC" "$OUT"

CC=arm-linux-gnueabihf-gcc
NM=arm-linux-gnueabihf-nm
OBJDUMP=arm-linux-gnueabihf-objdump
READELF=arm-linux-gnueabihf-readelf
CPU_V7=cortex-a15                            # ARMv7-A with NEON, VFPv4 and integer division
# Variants of the libraries in portable C: with NEON (the compiler may vectorise) and without NEON.
FL_NEON="-O2 -march=armv7-a -mfpu=neon -mfloat-abi=hard"
FL_NO_NEON="-O2 -march=armv7-a -mfpu=vfpv3-d16 -mfloat-abi=hard"

# fetch_src <directory> <url> <full commit>: clone without history of the pinned commit, in $SRC/<directory>.
fetch_src() {
    local d="$SRC/$1"
    if [ "$(git -C "$d" rev-parse HEAD 2>/dev/null)" != "$3" ]; then
        rm -rf "$d"
        git init -q "$d" && git -C "$d" remote add origin "$2" \
          && git -C "$d" fetch -q --depth 1 origin "$3" && git -C "$d" -c advice.detachedHead=false checkout -q FETCH_HEAD \
          || { echo "could not clone $1 at $3"; return 1; }
    fi
}

# Vectors as text (once): ML-KEM (all files), ML-DSA verification and signing, and their negative controls.
vectors() {
    [ -f "$VEC/ready" ] && { minis; return 0; }
    : >"$VEC/count.txt"
    for P in 512 768 1024; do
        python3 -I "$HERE/mlkem_full_to_text.py" "$WY/testvectors_v1" $P >"$VEC/mlkem_$P.txt" 2>>"$VEC/count.txt"
        python3 -I "$HERE/mlkem_full_to_text.py" "$WY/testvectors_v1" $P control >"$VEC/mlkem_control_$P.txt" 2>/dev/null
        { grep -m1 '^K|' "$VEC/mlkem_$P.txt"; grep -m1 '^D|[0-9]*|valid|' "$VEC/mlkem_$P.txt"
          grep -m1 '^E|[0-9]*|valid|' "$VEC/mlkem_$P.txt"; grep -m1 '^X|[0-9]*|valid|' "$VEC/mlkem_$P.txt"; } >"$VEC/mlkem_mini_$P.txt"
    done
    for P in 44 65 87; do
        python3 -I "$HERE/mldsa_verify_to_text.py" "$WY/testvectors_v1" $P >"$VEC/mldsa_$P.txt" 2>>"$VEC/count.txt"
        python3 -I "$HERE/mldsa_verify_to_text.py" "$WY/testvectors_v1" $P control >"$VEC/mldsa_control_$P.txt" 2>/dev/null
        grep -m2 '^[0-9]*|valid|' "$VEC/mldsa_$P.txt" >"$VEC/mldsa_mini_$P.txt"
        for O in seed noseed; do
            python3 -I "$HERE/sign_to_text.py" "$WY/testvectors_v1/mldsa_${P}_sign_${O}_test.json" >"$VEC/sign_${P}_$O.txt"
            python3 -I "$HERE/sign_control.py" <"$VEC/sign_${P}_$O.txt" >"$VEC/sign_control_${P}_$O.txt"
            echo "ML-DSA-$P: mldsa_${P}_sign_${O}_test.json $(wc -l <"$VEC/sign_${P}_$O.txt")" >>"$VEC/count.txt"
        done
    done
    minis
    touch "$VEC/ready"
}
# One-vector files to check the code path (they do not count in the results).
minis() {
    local P
    for P in 44 65 87; do grep -m1 '^seed|[0-9]*|valid|' "$VEC/sign_${P}_seed.txt" >"$VEC/sign_mini_$P.txt"; done
}

# has_sym <binary> <symbol>: the symbol is in the symbol table (without grep -q, which with pipefail gives false "no").
has_sym() { $NM "$1" 2>/dev/null | awk -v s="$2" '$3==s{f=1} END{exit !f}'; }

header() {
    echo "# Date: $(date -u '+%d-%m-%Y %H:%M') UTC"
    echo "# Machine: $(uname -sm), $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) cores"
    echo "# Emulator: $(qemu-arm --version | head -n1), user mode (package qemu-user $(dpkg-query -W -f='${Version}' qemu-user 2>/dev/null))"
    echo "# Cross compiler: $($CC --version | head -n1) (package gcc-arm-linux-gnueabihf $(dpkg-query -W -f='${Version}' gcc-arm-linux-gnueabihf 2>/dev/null), libc6-dev-armhf-cross $(dpkg-query -W -f='${Version}' libc6-dev-armhf-cross 2>/dev/null))"
    echo "# Native compiler (x86_64 reference run): $(gcc --version | head -n1)"
    echo "# Library: $1"
    echo "# Wycheproof: C2SP/wycheproof commit $(git -C "$WY" rev-parse HEAD)"
    echo "# Vectors: $(tr '\n' ';' <"$VEC/count.txt")"
    echo "# Code: tests/arm32 (adapters; mlkem_full_harness.h for ML-KEM, mldsa_verify_harness.h for verification, sign_harness.h for signing)"
    echo "# Binaries linked with -static and run with qemu-arm -cpu <CPU>; the CPU of each variant is in its header."
}

# Run under emulation:  q <cpu> <binary> <arguments...>   ("q native ..." runs on x86_64, for the reference run)
q() { local cpu=$1; shift; if [ "$cpu" = native ]; then "$@"; else qemu-arm -cpu "$cpu" "$@"; fi; }

kem() { for P in 512 768 1024; do q "$1" "$2" "$VEC/mlkem_$P.txt" $P; done; }
dsa() { for P in 44 65 87; do q "$1" "$2" "$VEC/mldsa_$P.txt" $P; done; }

# Signing: prints the summary lines, the discrepancies in full, and groups the rest (invalid rejected, etc.).
sign() {
    local cpu=$1 bin=$2 P O s; shift 2
    for P in 44 65 87; do for O in seed noseed; do
        s="$(q "$cpu" "$bin" "$VEC/sign_${P}_$O.txt" $P "$@")"
        grep -v '^  ' <<<"$s"
        grep -E '^  (INVALID ACCEPTED|valid rejected|signature differs|public key differs)' <<<"$s" | sed 's/^/  DISCREPANCY/'
        grep -E '^  (invalid rejected|rejected by the adapter|no interface)' <<<"$s" | sed 's/ tcId=[0-9]*//' | sort | uniq -c | sed 's/^/   /'
    done; done
}

# Negative controls: how many discrepancies come out, and how many of them in vectors marked CONTROL.
kem_control() {
    local P s
    for P in 512 768 1024; do
        s="$(q "$1" "$2" "$VEC/mlkem_control_$P.txt" $P)"
        echo "   negative control ML-KEM-$P (7 inverted vectors, one per file and result): $(grep '^  DISCREPANCY' <<<"$s" | grep -c CONTROL) discrepancies in CONTROL vectors (7 expected), $(grep '^  DISCREPANCY' <<<"$s" | grep -vc CONTROL) in the rest"
    done
}
dsa_control() {
    local P s
    for P in 44 65 87; do
        s="$(q "$1" "$2" "$VEC/mldsa_control_$P.txt" $P)"
        echo "   negative control ML-DSA-$P verification (2 inverted vectors): $(grep '^  DISCREPANCY' <<<"$s" | grep -c CONTROL) discrepancies in CONTROL vectors (2 expected), $(grep '^  DISCREPANCY' <<<"$s" | grep -vc CONTROL) in the rest"
    done
}
sign_control() {
    local cpu=$1 bin=$2 P O s; shift 2
    for P in 44 65 87; do for O in seed noseed; do
        s="$(q "$cpu" "$bin" "$VEC/sign_control_${P}_$O.txt" $P "$@")"
        echo "   negative control ML-DSA-$P signing $O ($(grep -c '|CONTROL ' "$VEC/sign_control_${P}_$O.txt") inverted vectors): $(grep -E '^  (INVALID ACCEPTED|valid rejected|signature differs)' <<<"$s" | grep -c CONTROL) discrepancies in CONTROL vectors, $(grep -E '^  (INVALID ACCEPTED|valid rejected|signature differs)' <<<"$s" | grep -vc CONTROL) in others; no interface: $(grep -c '^  no interface' <<<"$s")"
    done; done
}

# Check that the specific code runs: qemu-arm -d in_asm logs every block it translates (it does so right before running
# it) with the symbol that contains it. trace <cpu> <bin> <vectors> <p> "<symbols>"
trace() {
    local cpu=$1 bin=$2 f=$3 p=$4 s log="$WORK/in_asm.$$.log"
    rm -f "$log"
    qemu-arm -cpu "$cpu" -d in_asm -D "$log" "$bin" "$f" "$p" >/dev/null 2>&1
    for s in $5; do
        printf '      %-44s %6s blocks executed (qemu -d in_asm)\n' "$s" "$(grep -c "^IN: $s\$" "$log")"
    done
    rm -f "$log"
}
# The <n> functions whose name matches <regex> with the most executed blocks: trace_top <cpu> <bin> <vectors> <p> <regex> <n>
trace_top() {
    local log="$WORK/in_asm.$$.log"
    rm -f "$log"
    qemu-arm -cpu "$1" -d in_asm -D "$log" "$2" "$3" "$4" >/dev/null 2>&1
    grep '^IN: ' "$log" | sed 's/^IN: //' | grep -E "$5" | sort | uniq -c | sort -rn | head -n "$6" \
        | awk '{printf "      %-56s %6s blocks executed (qemu -d in_asm)\n", $2, $1}'
    rm -f "$log"
}
# Symbols of an object or binary (names only)
symbols() { $NM "$@" 2>/dev/null | awk 'NF==3 {print $3} NF==2 && $1 ~ /^[A-Za-z]$/ {print $2}'; }

# Instructions that use q registers (they exist only in NEON) in the disassembly of a binary or object.
neon_q() { $OBJDUMP -d --no-show-raw-insn "$@" 2>/dev/null | grep -cE '\bq([0-9]|1[0-5])\b'; }
# Disassembly of one function by its address range (nm -S), even if it has local labels inside.
func_dis() {
    local l a s
    l="$($NM -S "$1" | awk -v f="$2" '$4==f && ($3=="T"||$3=="t") {print $1, $2; exit}')"
    [ -n "$l" ] || return 0
    a=$(( 16#${l% *} & ~1 )); s=$(( 16#${l#* } ))
    $OBJDUMP -d --no-show-raw-insn --start-address=$a --stop-address=$((a + s)) "$1" | grep -E '^ +[0-9a-f]+:'
}
# Number of instructions, instructions with d/q registers (NEON or VFP) and occurrences of a mnemonic in a function.
func_n() { func_dis "$1" "$2" | wc -l; }
func_dq() { func_dis "$1" "$2" | grep -cE '\b[dq]([0-9]|[12][0-9]|3[01])\b'; }
func_ins() { func_dis "$1" "$2" | awk '{print $2}' | grep -c "^$3"; }

# Discrepancies ("DISCREPANCY" lines) of an output, without the library name, to compare with x86_64.
discrepancies() { grep '^  DISCREPANCY' "$1" | sed 's/  */ /g' | sort; }
