#!/usr/bin/env bash
# Clones NSS without history (the commit we read) and builds it with the classic make system (coreconf), optimised,
# 64-bit, without gtests, against the system NSPR (Ubuntu package libnspr4-dev).
# Usage:  build.sh [working directory]      leaves the libraries in <work>/nss-src/dist
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
WORK="${1:-/tmp/code-reading}"
COMMIT=0f58147eac44b4c24ee56d2a1fca7108f10b3afa   # 18-11-2026 ("3.135 Beta")
R="$WORK/nss-src"; S="$R/nss"; mkdir -p "$R"
if [ ! -f "$S/Makefile" ]; then
    git init -q "$S" && git -C "$S" remote add origin https://github.com/nss-dev/nss.git \
      && git -C "$S" fetch -q --depth 1 origin "$COMMIT" && git -C "$S" -c advice.detachedHead=false checkout -q FETCH_HEAD \
      || { echo "could not clone NSS"; exit 2; }
fi
cd "$S" && make all BUILD_OPT=1 USE_64=1 NSS_DISABLE_GTESTS=1 \
    NSPR_INCLUDE_DIR=/usr/include/nspr NSPR_LIB_DIR=/usr/lib/x86_64-linux-gnu >"$R/make.log" 2>&1
echo "make ends with $? (log in $R/make.log)"
