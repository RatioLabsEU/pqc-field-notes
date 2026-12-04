#!/usr/bin/env bash
# Pure ML-KEM in TLS 1.3 (draft-ietf-tls-mlkem-11) · defined cases, no fuzzing.
# Everything runs inside a network namespace of its own (`unshare -rn`) in which only `lo` (127.0.0.1) exists.
# Usage: bash run.sh <step> [<step> ...]
#   prepare           NSS database (with the ML-KEM-1024 policy) and Botan policy
#   smoke             tls13_peer.py against itself (check of the script), pure and classical groups
#   srv:<impl>        the SERVER <impl> against the tls13_peer.py client (altered encapsulation key)
#   cli:<impl>        the CLIENT <impl> against the tls13_peer.py server (altered ciphertext)
#   impl: openssl-master openssl-3.6 openssl-3.5 boringssl wolfssl go rustls nss botan
# REPS=2 by default. Logs in /tmp/tls13-pure/logs/{srv,cli}_<impl>.log. Ports 6101 (test server)
# and 6201-6400 (server under test), only on 127.0.0.1 inside the network namespace.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -z "${IN_NETNS:-}" ]; then exec unshare -rn env IN_NETNS=1 bash "$0" "$@"; fi
ip link set lo up
B=/tmp/tls13-pure; I=$B/inst; S=$B/src; L=$B/logs; C=$B/certs; T=$HERE/tls13_peer.py
PY="$B/venv/bin/python -I"
NSSLIB=$I/nss/dist/lib
export TMPDIR=$B/tmp
REPS=${REPS:-2}
mkdir -p "$L" "$B/tmp" "$B/bin"

now() { TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S'; }
header() {
  echo "# $(now) CET · $(uname -srm) · network interfaces: $(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')"
  [ -f "$I/$1/VERSION" ] && echo "# $(cat "$I/$1/VERSION")"
  echo "# tls13_peer.py sha256 $(sha256sum "$T" | cut -c1-16)...; python $($B/venv/bin/python -V 2>&1 | cut -d' ' -f2); $(grep -i -E '^(cryptography|kyber-py)==' "$I/venv_freeze.txt" | tr '\n' ' ')"
}
wait_ready() {
  for _ in $(seq 150); do grep -q READY "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "!! the test server did not start:"; cat "$1"; return 1
}
wait_listen() {  # without connecting (a probe connection would use up the only accept of some servers)
  local h; h=$(printf '%04X' "$1")
  for _ in $(seq 150); do
    grep -q -E ":$h [0-9A-F]+:0000 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# Pure ML-KEM groups of each implementation (checked in the code; the normal case confirms it)
groups_of() {
  case $1 in
    openssl-*|wolfssl|botan) echo "MLKEM512 MLKEM768 MLKEM1024" ;;
    rustls) echo "MLKEM768 MLKEM1024" ;;
    boringssl|go|nss) echo "MLKEM1024" ;;
  esac
}
classical_of() { echo "x25519 secp256r1"; }

# Group name in the syntax of each implementation
gname() {  # gname <impl> <tls13_peer group>
  local i=$1 g=$2
  case $i:$g in
    openssl-*:x25519) echo X25519 ;; openssl-*:secp256r1) echo P-256 ;; openssl-*:*) echo "$g" ;;
    boringssl:x25519) echo X25519 ;; boringssl:secp256r1) echo P-256 ;; boringssl:*) echo "$g" ;;
    wolfssl:MLKEM512) echo "--pqc ML_KEM_512" ;; wolfssl:MLKEM768) echo "--pqc ML_KEM_768" ;;
    wolfssl:MLKEM1024) echo "--pqc ML_KEM_1024" ;; wolfssl:x25519) echo "-t" ;; wolfssl:secp256r1) echo "" ;;
    go:x25519|rustls:x25519) echo X25519 ;; go:secp256r1|rustls:secp256r1) echo P256 ;;
    go:secp384r1|rustls:secp384r1) echo P384 ;; go:*|rustls:*) echo "$g" ;;
    nss:x25519) echo x25519 ;; nss:secp256r1) echo P256 ;; nss:*) echo "$g" ;;
    botan:MLKEM512) echo ML-KEM-512 ;; botan:MLKEM768) echo ML-KEM-768 ;; botan:MLKEM1024) echo ML-KEM-1024 ;;
    botan:*) echo "$g" ;;
    *) echo "$g" ;;
  esac
}

p_prepare() {
  if [ -x "$NSSLIB/../bin/certutil" ]; then
    rm -rf "$B/nssdb"; mkdir -p "$B/nssdb"
    LD_LIBRARY_PATH=$NSSLIB "$I/nss/dist/bin/certutil" -N -d "sql:$B/nssdb" --empty-password
    LD_LIBRARY_PATH=$NSSLIB "$I/nss/dist/bin/pk12util" -i "$C/rsa.p12" -d "sql:$B/nssdb" -W "" >/dev/null
    # NSS ships ML-KEM-1024 disabled for TLS key exchange (lib/util/secoid.c, "applications must opt in");
    # it is enabled with the policy of the internal module, as tests/common/init.sh does (setup_policy)
    sed -i '/^NSS=Flags=internal/a config=allow=mlkem1024' "$B/nssdb/pkcs11.txt"
    cat "$B/nssdb/pkcs11.txt"
  fi
  printf '%s\n' "allow_tls12 = false" "allow_tls13 = true" \
    "key_exchange_groups = ML-KEM-512 ML-KEM-768 ML-KEM-1024 x25519 secp256r1" > "$B/botan_srv.txt"
  ls -l "$B/bin" "$B/nssdb" 2>/dev/null
}

# ---------------- SERVER side: the server <impl> against the tls13_peer.py client ----------------
srv_argv() {  # srv_argv <impl> <port> <group> -> CMD, RUNDIR
  local impl=$1 P=$2 G=${3:-}
  RUNDIR=$B; CMD=()
  case $impl in
    openssl-*) CMD=("$I/$impl/bin/openssl" s_server -accept 127.0.0.1:$P -cert $C/rsa.crt -key $C/rsa.key -tls1_3
                    -groups MLKEM512:MLKEM768:MLKEM1024:X25519:P-256 -www -naccept 1) ;;
    boringssl) CMD=("$I/boringssl/bin/bssl" server -accept $P -cert $C/rsa.crt -key $C/rsa.key
                    -curves MLKEM1024:X25519:P-256 -www) ;;
    # the wolfSSL example server does not accept pure ML-KEM unless it is enabled with --pqc (wolfSSL_set_groups)
    wolfssl) RUNDIR=$S/wolfssl; CMD=("$I/wolfssl/bin/server" -p $P -v 4 -c $C/rsa.crt -k $C/rsa.key -d -g)
             case $G in MLKEM*) CMD+=($(gname wolfssl "$G")) ;; esac ;;
    go) CMD=("$I/go/bin/go_tls" -mode server -addr 127.0.0.1:$P -cert $C/rsa.crt -key $C/rsa.key
             -groups MLKEM1024,X25519,P256) ;;
    rustls) CMD=("$I/rustls/bin/rustls_tls" server 127.0.0.1:$P $C/rsa.crt $C/rsa.pk8.pem MLKEM768,MLKEM1024,X25519,P256) ;;
    nss) CMD=(env LD_LIBRARY_PATH=$NSSLIB "$I/nss/dist/bin/selfserv" -p $P -d sql:$B/nssdb -n server
              -V tls1.3:tls1.3 -I MLKEM1024,x25519,P256) ;;
    botan) CMD=("$I/botan/bin/botan" tls_server $C/rsa.crt $C/rsa.pk8.pem --port=$P --policy=$B/botan_srv.txt) ;;
  esac
}

NCASE=0
srv_case() {  # srv_case <impl> <group> <client defect> <repetition>
  # a different port for each case (6201-6400): the Botan server does not use SO_REUSEADDR and cannot listen again
  # on a port with connections in TIME_WAIT
  NCASE=$((NCASE + 1))
  local impl=$1 G=$2 D=$3 r=$4 P=$((6201 + NCASE % 200)) sl=$B/tmp/srv_$1.out st=$B/tmp/srv_$1.strace
  rm -f "$st" "$sl"
  srv_argv "$impl" $P "$G"
  ( cd "$RUNDIR" && exec strace -f -qq -e trace=write,writev,sendto,sendmsg -xx -s 32 -o "$st" "${CMD[@]}" ) > "$sl" 2>&1 &
  local ps=$!
  if ! wait_listen $P; then echo "!! [$impl] the server is not listening on $P"; tail -5 "$sl"; kill $ps 2>/dev/null; wait $ps 2>/dev/null; return; fi
  echo "----- [server $impl] tls13_peer client: $G, client share: $D (repetition $r)"
  timeout 40 $PY "$T" client --port $P --group "$G" --defect "$D" --after-hrr none --timeout 8 2>&1 \
    | grep -E 'RESULT|ALERT|VERIFIED|client share|HelloRetry|recv' | cut -c1-230 | sed 's/^/  client| /'
  sleep 0.3
  pkill -TERM -P $ps 2>/dev/null; kill $ps 2>/dev/null; wait $ps 2>/dev/null
  # alert bytes written by the server process (record 0x15, version 03 01/03 03, length 2)
  grep -E '\\x15\\x03\\x0[13]\\x00\\x02' "$st" | cut -c1-200 | sed 's/^/  server strace| /'
  grep -i -E 'error|alert|fail|handshake|illegal|bad|invalid|panic|abort|negotiat|unexpected' "$sl" \
    | grep -v -E '^(ACCEPT|-----)' | tail -n 4 | cut -c1-220 | sed 's/^/  server| /'
}

p_srv() {
  local impl=$1 G D r ds
  {
    header "$impl"
    echo "# server side: requires illegal_parameter (02 2f) for an ek of the wrong length or with a coefficient >= 3329"
    for G in $(groups_of "$impl"); do
      for D in normal short extra_end coef coef4095 coef_last; do
        for r in $(seq "$REPS"); do srv_case "$impl" "$G" "$D" "$r"; done
      done
    done
    for G in $(classical_of "$impl"); do
      case $G in x25519) ds="normal short extra_end ecdhe_zero" ;; *) ds="normal short extra_end ecdhe_off_curve" ;; esac
      for D in $ds; do for r in $(seq "$REPS"); do srv_case "$impl" "$G" "$D" "$r"; done; done
    done
  } > "$L/srv_$impl.log" 2>&1
}

# ---------------- CLIENT side: the client <impl> against the tls13_peer.py server ----------------
cli_argv() {  # cli_argv <impl> <group> <port> -> CMD, RUNDIR
  local impl=$1 G=$2 P=$3 n
  n=$(gname "$impl" "$G")
  RUNDIR=$B; CMD=()
  case $impl in
    boringssl) CMD=("$I/boringssl/bin/bssl" client -connect 127.0.0.1:$P -curves "$n" -min-version tls1.3) ;;
    wolfssl) RUNDIR=$S/wolfssl; CMD=("$I/wolfssl/bin/client" -h 127.0.0.1 -p $P -v 4 -d $n) ;;
    go) CMD=("$I/go/bin/go_tls" -mode client -addr 127.0.0.1:$P -groups "$n") ;;
    rustls) CMD=("$I/rustls/bin/rustls_tls" client 127.0.0.1:$P "$n") ;;
    nss) CMD=(env LD_LIBRARY_PATH=$NSSLIB "$I/nss/dist/bin/tstclnt" -h 127.0.0.1 -p $P -o -V tls1.3:tls1.3 -I "$n" -d sql:$B/nssdb) ;;
    botan) printf '%s\n' "allow_tls12 = false" "allow_tls13 = true" "key_exchange_groups = $n" \
             "key_exchange_groups_to_offer = $n" > "$B/tmp/botan_cli.txt"
           # trusts the self-signed certificate of tls13_peer.py (CN and SAN localhost; it connects to 127.0.0.1)
           CMD=("$I/botan/bin/botan" tls_client 127.0.0.1 --port=$P --policy=$B/tmp/botan_cli.txt --skip-system-cert-store
                --trusted-cas=$C/cert.pem --skip-hostname-check) ;;
  esac
}

cli_case() {  # cli_case <impl> <group> <server defect> <repetition>
  local impl=$1 G=$2 D=$3 r=$4 P=6101 sl=$B/tmp/cli_srv_$1.out st=$B/tmp/cli_$1.strace co=$B/tmp/cli_$1.out
  rm -f "$st" "$co"
  # --pause 0.5: if the client aborts when it reads the ServerHello, its alert arrives before the rest of the flight
  $PY "$T" server --port $P --group "$G" --defect "$D" --times 1 --timeout 10 --pause 0.5 --accept-wait 15 --dir "$C" > "$sl" 2>&1 &
  local ps=$!
  wait_ready "$sl" || { kill $ps 2>/dev/null; return; }
  echo "----- [client $impl] tls13_peer server: $G, server share: $D (repetition $r)"
  cli_argv "$impl" "$G" $P
  ( cd "$RUNDIR" && printf 'GET / HTTP/1.0\r\n\r\n' | timeout 25 strace -f -qq -e trace=write,writev,sendto,sendmsg -xx -s 32 -o "$st" "${CMD[@]}" ) > "$co" 2>&1
  echo "  (the client exited with $?)"
  wait $ps
  grep -E 'RESULT|ALERT|server share|closed|VERIFIED|encrypted record|ERROR' "$sl" | cut -c1-260 | sed 's/^/  tls13_peer server| /'
  grep -E '\\x15\\x03\\x0[13]\\x00\\x02' "$st" | cut -c1-200 | sed 's/^/  client strace| /'
  tr -d '\r' < "$co" | grep -v -E '^(-----|[A-Za-z0-9+/=]{40,}$)' | grep -v '^$' | tail -n 4 | cut -c1-220 | sed 's/^/  client| /'
}

p_cli() {
  local impl=$1 G D r ds
  {
    header "$impl"
    echo "# client side: requires illegal_parameter (02 2f) for a ciphertext whose length is not that of the group"
    for G in $(groups_of "$impl"); do
      for D in normal ct_short ct_long extra_end_random16; do
        for r in $(seq "$REPS"); do cli_case "$impl" "$G" "$D" "$r"; done
      done
    done
    for G in $(classical_of "$impl"); do
      case $G in x25519) ds="normal ecdhe_short ecdhe_long" ;; *) ds="normal ecdhe_off_curve ecdhe_short ecdhe_long" ;; esac
      for D in $ds; do for r in $(seq "$REPS"); do cli_case "$impl" "$G" "$D" "$r"; done; done
    done
  } > "$L/cli_$impl.log" 2>&1
}

p_smoke() {
  # Check of the script: tls13_peer.py server against tls13_peer.py client (tests no library)
  {
    header tls13_peer
    local G P=6301
    for G in MLKEM512 MLKEM768 MLKEM1024 x25519 secp256r1; do
      $PY "$T" server --port $P --group "$G" --defect normal --times 1 --timeout 10 --dir "$C" > "$B/tmp/smoke.out" 2>&1 &
      local ps=$!
      wait_ready "$B/tmp/smoke.out"
      echo "----- smoke $G"
      timeout 30 $PY "$T" client --port $P --group "$G" --defect normal --timeout 8 2>&1 | grep RESULT | sed 's/^/  client| /'
      wait $ps
      grep RESULT "$B/tmp/smoke.out" | sed 's/^/  server| /'
    done
    $B/venv/bin/python -I -c "import sys; sys.path.insert(0, '$HERE'); import tls13_peer as t
for n in (512, 768, 1024):
    print('ML-KEM-%d with %s' % (n, t.kem_source(n)))
    k, ek = t.kem_pair(n); ss, ct = t.kem_encaps(n, ek); assert k.decapsulate(ct) == ss
    for d in ('coef', 'coef4095', 'coef_last'):
        p, _ = t.client_share({512: 0x200, 768: 0x201, 1024: 0x202}[n], d); assert not t.passes_fips203_72(p, n)
    print('  encaps/decaps round trip and the FIPS 203 7.2 checks of the script: ok')"
  } > "$L/smoke.log" 2>&1
  cat "$L/smoke.log"
}

for step in "$@"; do
  echo "=== $step $(now)"
  case $step in
    srv:*) p_srv "${step#srv:}" ;;
    cli:*) p_cli "${step#cli:}" ;;
    *) "p_$step" ;;
  esac
  echo "=== done $step $(now)"
done
