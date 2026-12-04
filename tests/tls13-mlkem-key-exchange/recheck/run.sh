#!/usr/bin/env bash
# Independent re-check of the hybrid key-exchange results for the OpenSSL and BoringSSL clients, and of the 0x06/0x07
# point for OpenSSL. Runs the cases inside a network namespace of its own in which only `lo` exists.
# Usage: bash run.sh <step> [<step> ...]   steps: certs smoke b b2 c
#   certs   test certificate for tls13_recheck_peer.py (ECDSA P-256, CN=localhost)
#   smoke   one normal handshake with the OpenSSL master and BoringSSL clients (checks the set-up)
#   b       OpenSSL and BoringSSL clients against our server with a defective server share (hybrid and classical groups)
#   b2      the same for OpenSSL only, adding the pure ML-KEM groups MLKEM768 and MLKEM1024
#   c       OpenSSL s_server against our client sending a valid P-256/P-384 point in the 0x06/0x07 form
# Needs what build.sh leaves in /tmp/tls13-recheck. Logs in /tmp/tls13-recheck/logs/.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -z "${IN_NETNS:-}" ]; then exec unshare -rn env IN_NETNS=1 bash "$0" "$@"; fi
ip link set lo up
B=/tmp/tls13-recheck; I=$B/inst; L=$B/logs; T=$HERE/tls13_recheck_peer.py
PY="$B/venv/bin/python -I"
export TMPDIR=$B/tmp
mkdir -p "$L" "$B/tmp"

header() {
  echo "# $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S') CET · $(uname -srm) · network interfaces: $(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')"
  for f in "$@"; do [ -f "$I/$f/VERSION" ] && echo "# $(cat "$I/$f/VERSION")"; done
  echo "# python: $($B/venv/bin/python -V 2>&1); $(grep -i -E '^(cryptography)==' "$I/venv_freeze.txt")"
}
wait_ready() {
  for _ in $(seq 150); do grep -q READY "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "!! the test server did not start:"; cat "$1"; return 1
}

p_certs() {
  [ -f "$B/certs/cert.pem" ] || $PY "$T" cert "$B/certs"
  ls -l "$B/certs"
}

p_smoke() {
  b_case openssl-master SecP256r1MLKEM768 SecP256r1MLKEM768 normal
  b_case boringssl X25519MLKEM768 X25519MLKEM768 normal
}

# ---------- B and C: OpenSSL and BoringSSL clients against our server ----------
b_case() {  # <impl> <tls13_recheck_peer group> <client group name> <defect>
  local impl=$1 G=$2 Gc=$3 D=$4 P=5801 sl=$B/tmp/b_srv_$$.log
  local st=$B/tmp/strace_$$.txt
  # --pause: the server waits 0.5 s after the ServerHello before sending the rest of the flight (see tls13_recheck_peer.py)
  $PY "$T" server --port $P --group "$G" --defect "$D" --times 1 --timeout 10 --pause 0.5 --dir "$B/certs" > "$sl" 2>&1 &
  local ps=$!
  wait_ready "$sl" || return
  echo "----- [$impl] group $G, server share: $D"
  # strace: a second capture, independent of the server, of the bytes that the client process writes to the socket
  if [ "$impl" = boringssl ]; then
    timeout 20 strace -f -qq -e trace=write,sendto,sendmsg -xx -s 16 -o "$st" \
      "$I/boringssl/bin/bssl" client -connect 127.0.0.1:$P -curves "$Gc" < /dev/null 2>&1 | head -12 | sed 's/^/  bssl| /'
  else
    timeout 20 strace -f -qq -e trace=write,sendto,sendmsg -xx -s 16 -o "$st" \
      "$I/$impl/bin/openssl" s_client -connect 127.0.0.1:$P -servername localhost -tls1_3 -groups "$Gc" < /dev/null 2>&1 \
      | grep -E 'error|alert|Verify|Negotiated|Peer Temp|Protocol|Cipher is|SSL routines|CONNECTED|DONE|hello' | head -12 | sed 's/^/  openssl| /'
  fi
  # (BoringSSL writes the change_cipher_spec and the alert in a single call: the pattern is not anchored)
  grep -E '\\x15\\x03\\x03\\x00\\x02' "$st" | sed 's/^/  client strace| /'
  wait $ps
  sed 's/^/  server| /' "$sl" | grep -E 'RESULT|ALERT|server share|closed|Finished|encrypted record|ERROR'
}
p_b() {
  local impls=${B_IMPL:-openssl-master openssl-3.6 openssl-3.5 boringssl}
  {
    header openssl-master openssl-3.6 openssl-3.5 boringssl
    for impl in $impls; do
      [ -x "$I/$impl/bin/openssl" ] || [ -x "$I/$impl/bin/bssl" ] || continue
      for D in normal ct_short ct_long extra_end ecdhe_zero; do b_case "$impl" X25519MLKEM768 X25519MLKEM768 "$D"; done
      if [ "$impl" != boringssl ]; then
        for G in SecP256r1MLKEM768 SecP384r1MLKEM1024; do
          for D in normal ct_short ct_long extra_end ecdhe_off_curve ecdhe_06; do b_case "$impl" "$G" "$G" "$D"; done
        done
      fi
      # controls with classical groups
      for D in normal ecdhe_zero ecdhe_short ecdhe_long; do b_case "$impl" x25519 X25519 "$D"; done
      for D in normal ecdhe_off_curve ecdhe_short ecdhe_long ecdhe_06; do b_case "$impl" secp256r1 P-256 "$D"; done
      [ "$impl" != boringssl ] && for D in ecdhe_off_curve ecdhe_06; do b_case "$impl" secp384r1 P-384 "$D"; done
    done
  } > "$L/b_client_alerts.log" 2>&1
}
# ---------- B2: the same as B, OpenSSL only, adding the pure ML-KEM groups ----------
p_b2() {
  local impls=${B_IMPL:-openssl-master openssl-3.6 openssl-3.5}
  {
    header openssl-master openssl-3.6 openssl-3.5
    for impl in $impls; do
      [ -x "$I/$impl/bin/openssl" ] || continue
      for G in MLKEM768 MLKEM1024; do
        for D in normal ct_short ct_long; do b_case "$impl" "$G" "$G" "$D"; done
      done
      for D in normal ct_short ct_long extra_end ecdhe_zero; do b_case "$impl" X25519MLKEM768 X25519MLKEM768 "$D"; done
      for G in SecP256r1MLKEM768 SecP384r1MLKEM1024; do
        for D in normal ct_short ct_long extra_end ecdhe_off_curve; do b_case "$impl" "$G" "$G" "$D"; done
      done
      for D in normal ecdhe_zero ecdhe_short ecdhe_long; do b_case "$impl" x25519 X25519 "$D"; done
      for D in normal ecdhe_off_curve ecdhe_short ecdhe_long; do b_case "$impl" secp256r1 P-256 "$D"; done
      b_case "$impl" secp384r1 P-384 ecdhe_off_curve
    done
  } > "$L/b2_openssl_with_pure_mlkem.log" 2>&1
}
p_c() {
  # C, server side: our client sends the P-256/P-384 point in the 0x06/0x07 form to OpenSSL s_server
  local P=5901
  {
    header openssl-master openssl-3.6 openssl-3.5
    for impl in openssl-master openssl-3.6 openssl-3.5; do
      [ -x "$I/$impl/bin/openssl" ] || continue
      for G in SecP256r1MLKEM768 SecP384r1MLKEM1024 secp256r1 secp384r1; do
        for D in normal ecdhe_06; do
          "$I/$impl/bin/openssl" s_server -accept 127.0.0.1:$P -cert "$B/certs/cert.pem" -key "$B/certs/key.pem" -tls1_3 \
            -groups SecP256r1MLKEM768:SecP384r1MLKEM1024:P-256:P-384 -www -naccept 1 > "$B/tmp/c_srv_$$.log" 2>&1 &
          local ps=$!
          sleep 0.7
          echo "----- [$impl s_server] client: $G, share $D"
          timeout 30 $PY "$T" client --port $P --group "$G" --defect "$D" --timeout 10 2>&1 | grep -E 'RESULT|ALERT|VERIFIED|client share' | sed 's/^/  client| /'
          sleep 0.5; kill $ps 2>/dev/null; wait $ps 2>/dev/null
          grep -v -E '^(ACCEPT|-----|[A-Za-z0-9+/=]{20,}$)' "$B/tmp/c_srv_$$.log" | head -5 | sed 's/^/  s_server| /'
        done
      done
    done
  } > "$L/c_point_06.log" 2>&1
}

for step in "$@"; do
  echo "=== $step $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
  "p_$step"
  echo "=== done $step $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S')"
done
