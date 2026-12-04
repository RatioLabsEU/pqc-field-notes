#!/usr/bin/env bash
# 32-bit ARM: runs every implementation, one after another, and leaves one log per implementation in $WORK/logs.
# Usage:  bash run.sh [wolfssl mlkem_native mldsa_native pqcrystals liboqs openssl go_arm m_profile]
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
HERE="$(cd "$(dirname "$0")" && pwd)"
WORK="${WORK:-/tmp/arm32}"; mkdir -p "$WORK/logs"
[ $# -gt 0 ] || set -- wolfssl mlkem_native mldsa_native pqcrystals liboqs openssl go_arm m_profile
for I in "$@"; do
    echo "$(date '+%H:%M:%S') starting $I"
    bash "$HERE/$I.sh" >"$WORK/logs/$I.log" 2>&1
    echo "$(date '+%H:%M:%S') finished $I (exit $?)"
done
