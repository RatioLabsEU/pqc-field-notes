#!/usr/bin/env bash
# Downloads the source code (pinned versions) into /tmp/d_ssh/src and searches it for the methods.
# It only downloads source code; it runs nothing that it downloads.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
D=/tmp/d_ssh; S=$D/src
mkdir -p "$S" "$D/logs" "$D/tmp"
cd "$S" || exit 1
clone_tag() {  # <dir> <url> <tag>
  [ -d "$1/.git" ] || timeout 900 git clone -q --depth 1 --branch "$3" "$2" "$1" 2>&1 | tail -2
  echo "$1 $3 $(git -C "$1" rev-parse HEAD 2>/dev/null)"
}
{
  echo "# $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S') CET"
  clone_tag openssh  https://github.com/openssh/openssh-portable V_10_6_P2
  clone_tag libssh   https://git.libssh.org/projects/libssh.git libssh-0.12.2
  clone_tag dropbear https://github.com/mkj/dropbear DROPBEAR_2026.94
  clone_tag xcrypto  https://go.googlesource.com/crypto v0.59.0
  clone_tag asyncssh https://github.com/ronf/asyncssh v2.24.1
  clone_tag paramiko https://github.com/paramiko/paramiko 5.1.0
  clone_tag russh    https://github.com/Eugeny/russh v0.65.4
  clone_tag wolfssh  https://github.com/wolfSSL/wolfssh v1.6.0-stable
  clone_tag libssh2  https://github.com/libssh2/libssh2 libssh2-1.11.1
} | tee "$D/logs/sources.txt"
echo "== methods that appear in each source tree"
for p in openssh libssh dropbear xcrypto asyncssh paramiko russh wolfssh libssh2; do
  printf '%-9s' "$p"
  for m in mlkem768x25519-sha256 mlkem768nistp256-sha256 mlkem1024nistp384-sha384 sntrup761x25519-sha512; do
    n=$(grep -r -l --exclude-dir=.git -F "$m" "$p" 2>/dev/null | wc -l)
    printf ' %s=%s' "$m" "$n"
  done
  echo
done | tee -a "$D/logs/sources.txt"
