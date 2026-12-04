#!/usr/bin/env bash
# Hybrid key exchange tests · writes $LOGS/install.log: everything that was installed or downloaded for these tests.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/common.sh"
{
  echo "# Date: $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M') CET"
  echo "# Machine: $(uname -s) $(uname -m), $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) cores"
  echo "# Everything in $WORK. Nothing was installed with apt or sudo; ~ was not touched."
  echo "# System tools used as they are: $(gcc --version | head -1); $(cmake --version | head -1); $(go version); $(python3 -V); $(~/.cargo/bin/rustc --version); $(/usr/bin/openssl version) (only to generate the certificates)"
  echo
  echo "== Clones (git clone --depth 1) in $SRC"
  for d in "$SRC"/*/; do
    [ -d "$d/.git" ] && echo "  $(basename "$d"): $(git -C "$d" remote get-url origin) $(git -C "$d" log -1 --format='%H %ci')"
  done
  echo
  echo "== Downloads (tarballs) in $WORK/downloads"
  (cd "$WORK/downloads" 2>/dev/null && sha256sum *.tar.* 2>/dev/null | sed 's/^/  /')
  echo
  echo "== Python virtual environment $WORK/venv (pip install --no-cache-dir)"
  "$WORK/venv/bin/pip" freeze 2>/dev/null | sed 's/^/  /'
  echo
  echo "== Crates of rustls_tls (Cargo, CARGO_HOME=$CARGO_HOME)"
  (cd "$WORK/rustls_tls" 2>/dev/null && cargo tree -q -e normal --prefix none 2>/dev/null | sort -u | sed 's/^/  /')
  echo
  echo "== Go program (go_tls): no external dependencies"
  echo
  echo "== Disk usage of $WORK"
  du -sh "$WORK" 2>/dev/null | sed 's/^/  /'
} > "$LOGS/install.log"
echo "$LOGS/install.log"
