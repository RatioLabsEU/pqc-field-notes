#!/usr/bin/env bash
# 32-bit ARM: can M-profile code (Cortex-M, Armv8.1-M with MVE) run with qemu-arm in user mode?
# It is there to state, with a fact and not from memory, why pqm4 and the "armv81m" back ends of mlkem-native and
# mldsa-native are outside this test. Usage:  bash m_profile.sh > m_profile.log
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
. "$(dirname "$0")/common.sh"
echo "# Date: $(date -u '+%d-%m-%Y %H:%M') UTC"
echo "# Emulator: $(qemu-arm --version | head -n1)"
echo "# Cross compiler: $($CC --version | head -n1)"
echo
echo "M-profile CPUs in the list of qemu-arm -cpu help: $(qemu-arm -cpu help 2>&1 | grep -oE 'cortex-m[0-9a-z]+' | sort -u | tr '\n' ' ')"
D="$WORK/m_profile"; mkdir -p "$D"
printf '#include <stdio.h>\nint main(void) { puts("hello from 32-bit ARM"); return 0; }\n' >"$D/hello.c"
$CC -O2 -static "$D/hello.c" -o "$D/hello" || exit 2
for CPU in cortex-a7 cortex-a15 max cortex-r5 cortex-m3 cortex-m4 cortex-m55; do
    R="$(timeout 20 qemu-arm -cpu $CPU "$D/hello" 2>&1 | head -n 2 | tr '\n' ' ')"
    echo "qemu-arm -cpu $CPU hello (ARMv7-A Linux program): \"$R\""
done
echo
echo "One MVE (Armv8.1-M) instruction assembled for each profile:"
printf '.syntax unified\n.thumb\n.text\n.global f\n.type f, %%function\nf:\n vldrw.u32 q0, [r0]\n vstrw.32 q0, [r1]\n bx lr\n' >"$D/mve.S"
for M in "armv8.1-m.main+mve" "armv7-a -mfpu=neon" "armv8-a -mfpu=neon-fp-armv8"; do
    echo "   -march=$M: $($CC -march=$M -mfloat-abi=hard -c "$D/mve.S" -o "$D/mve.o" 2>&1 | grep -m2 -iE 'error' | tr '\n' ' ' | cut -c1-200)$( [ -f "$D/mve.o" ] && echo 'assembles' ; rm -f "$D/mve.o")"
done
echo "(A Linux program for the A profile does not start on an M-profile CPU; bare-metal M-profile code,"
echo " such as pqm4, needs full-system emulation, qemu-system-arm with a board, which is not this test.)"
rm -rf "$D"
