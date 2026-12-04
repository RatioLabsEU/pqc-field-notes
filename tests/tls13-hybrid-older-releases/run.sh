#!/usr/bin/env bash
# TLS 1.3 hybrid key exchange (RFC 10024) in older and distribution releases: the cases of
# ../tls13-mlkem-key-exchange/hybrid, run with the hand-written peer tls13_peer.py, shared with
# ../tls13-mlkem-key-exchange/pure. Extended from ../tls13-mlkem-key-exchange/pure/run.sh. Defined cases, each with
# the response the standard requires; no fuzzing.
# Everything runs inside a network namespace of its own (`unshare -rn`) in which only `lo` (127.0.0.1) exists.
# Usage: bash run.sh <step> [<step> ...]
#   smoke             tls13_peer.py against itself with the hybrid and the classical groups (control of the script)
#   srv:<impl>        the SERVER <impl> against the tls13_peer.py client (client share altered)
#   cli:<impl>        the CLIENT <impl> against the tls13_peer.py server (server share altered)
#   impl: openssl-<v> go-<v> gnutls-<v> nss-<v> rustls-<v> wolfssl-<tag> (built by build.sh in /tmp/tls13-older/inst)
#         ref-openssl-3.5.9 ref-go-1.27.3 ref-nss-3.135 ref-rustls-0.23.46 ref-wolfssl-master
#         (current versions already built by ../tls13-mlkem-key-exchange/pure/build.sh in /tmp/tls13-pure/inst;
#         they are only read and run)
# Variables: REPS (2), HYBRIDS (hybrid groups to test, instead of those of hybrids_of), SUFFIX (log name suffix).
# Logs in /tmp/tls13-older/logs/{srv,cli}_<impl>${SUFFIX}.log. Ports: 7101 (test server), 7201-7400 (server under
# test), only on 127.0.0.1 inside the network namespace. Each run has a network namespace of its own, so two runs
# with different implementations can go at the same time (temporary files carry the implementation name).
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -z "${IN_NETNS:-}" ]; then exec unshare -rn env IN_NETNS=1 bash "$0" "$@"; fi
ip link set lo up
WORK=/tmp/tls13-older; INST=$WORK/inst; SRC=$WORK/src; LOGS=$WORK/logs; CERTS=$WORK/certs
PEER=$HERE/../tls13-mlkem-key-exchange/pure/tls13_peer.py; REF=/tmp/tls13-pure
PY="$WORK/venv/bin/python -I"
export TMPDIR=$WORK/tmp
REPS=${REPS:-2}
SUFFIX=${SUFFIX:-}
mkdir -p "$LOGS" "$WORK/tmp"

now() { TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S'; }
family() { local x=${1#ref-}; echo "${x%%-*}"; }
install_dir() {  # installation directory of <impl>
  case $1 in
    ref-openssl-3.5.9) echo $REF/inst/openssl-3.5 ;; ref-go-1.27.3) echo $REF/inst/go ;;
    ref-nss-3.135) echo $REF/inst/nss ;; ref-rustls-0.23.46) echo $REF/inst/rustls ;;
    ref-wolfssl-master) echo $REF/inst/wolfssl ;;
    *) echo "$INST/$1" ;;
  esac
}
header() {
  echo "# $(now) CET · $(uname -srm) · network interfaces: $(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')"
  local d; d=$(install_dir "$1"); [ -f "$d/VERSION" ] && echo "# $(cat "$d/VERSION")"
  echo "# tls13_peer.py sha256 $(sha256sum "$PEER" | cut -c1-16)...; python $($WORK/venv/bin/python -V 2>&1 | cut -d' ' -f2); $(grep -i -E '^(cryptography|kyber-py)==' "$INST/venv_freeze.txt" | tr '\n' ' ')"
}
wait_ready() {
  for _ in $(seq 150); do grep -q READY "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "!! the test server did not start:"; cat "$1"; return 1
}
wait_listening() {  # without connecting (a probe connection would use up the only accept of some servers)
  local h; h=$(printf '%04X' "$1")
  for _ in $(seq 150); do
    grep -q -E ":$h [0-9A-F]+:0000 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

ALL_HYBRIDS="X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024"
# Hybrid groups each version has (checked in the code or the documentation; the normal case confirms it)
hybrids_of() {
  [ -n "${HYBRIDS:-}" ] && { echo "$HYBRIDS"; return; }
  case $1 in
    openssl-*|ref-openssl-*) echo "$ALL_HYBRIDS" ;;
    go-1.24*|go-1.25*) echo "X25519MLKEM768" ;;
    go-*|ref-go-*) echo "$ALL_HYBRIDS" ;;
    gnutls-*) echo "$ALL_HYBRIDS" ;;   # 3.8.9 already has SecP384r1MLKEM1024 (NEWS of 3.8.9)
    ref-rustls-*) echo "X25519MLKEM768 SecP256r1MLKEM768" ;;
    rustls-*) echo "X25519MLKEM768" ;;
    nss-3.10*|nss-3.11[0-2]) echo "X25519MLKEM768" ;;   # lib/ssl/sslt.h: only mlkem768x25519 up to 3.112
    nss-*|ref-nss-*|wolfssl-*|ref-wolfssl-*) echo "$ALL_HYBRIDS" ;;
  esac
}

# Name of the group in the syntax of each implementation
group_name() {  # group_name <impl> <tls13_peer group>
  local f g=$2; f=$(family "$1")
  case $f:$g in
    openssl:x25519) echo X25519 ;; openssl:secp256r1) echo P-256 ;; openssl:*) echo "$g" ;;
    go:x25519|rustls:x25519) echo X25519 ;; go:secp256r1|rustls:secp256r1) echo P256 ;; go:*|rustls:*) echo "$g" ;;
    gnutls:X25519MLKEM768) echo GROUP-X25519-MLKEM768 ;; gnutls:SecP256r1MLKEM768) echo GROUP-SECP256R1-MLKEM768 ;;
    gnutls:SecP384r1MLKEM1024) echo GROUP-SECP384R1-MLKEM1024 ;; gnutls:x25519) echo GROUP-X25519 ;;
    gnutls:secp256r1) echo GROUP-SECP256R1 ;;
    # cmd/lib/secutil.c: up to 3.112 the name is "mlkem768x25519"; from 3.120 "x25519mlkem768" is accepted as well
    nss:X25519MLKEM768) case $1 in nss-3.10*|nss-3.11[0-2]) echo mlkem768x25519 ;; *) echo x25519mlkem768 ;; esac ;;
    nss:SecP256r1MLKEM768) echo secp256r1mlkem768 ;;
    nss:SecP384r1MLKEM1024) echo secp384r1mlkem1024 ;; nss:x25519) echo x25519 ;; nss:secp256r1) echo P256 ;;
    # examples/client/client.c: up to 5.8.2 the --pqc names were X25519_ML_KEM_768, P256_ML_KEM_768, P384_ML_KEM_1024
    wolfssl:X25519MLKEM768) case $1 in wolfssl-v5.8.[02]-*) echo X25519_ML_KEM_768 ;; *) echo X25519MLKEM768 ;; esac ;;
    wolfssl:SecP256r1MLKEM768) case $1 in wolfssl-v5.8.[02]-*) echo P256_ML_KEM_768 ;; *) echo SecP256r1MLKEM768 ;; esac ;;
    wolfssl:SecP384r1MLKEM1024) case $1 in wolfssl-v5.8.[02]-*) echo P384_ML_KEM_1024 ;; *) echo SecP384r1MLKEM1024 ;; esac ;;
    *) echo "$g" ;;
  esac
}
group_list() {  # group_list <impl> <separator>: all the groups (hybrid and classical) in the syntax of <impl>
  local impl=$1 sep=$2 out="" g
  for g in $(hybrids_of "$impl") x25519 secp256r1; do out="$out${out:+$sep}$(group_name "$impl" "$g")"; done
  echo "$out"
}

nssdb() {  # an NSS database of its own for each version (certutil and pk12util of that version)
  local impl=$1 d db; d=$(install_dir "$impl"); db=$WORK/nssdb-$impl
  if [ ! -f "$db/cert9.db" ]; then
    rm -rf "$db"; mkdir -p "$db"
    LD_LIBRARY_PATH=$d/dist/lib "$d/dist/bin/certutil" -N -d "sql:$db" --empty-password >&2
    LD_LIBRARY_PATH=$d/dist/lib "$d/dist/bin/pk12util" -i "$CERTS/rsa.p12" -d "sql:$db" -W "" >&2
  fi
  echo "$db"
}

# ---------------- SERVER side: the server <impl> against the tls13_peer.py client ----------------
srv_argv() {  # srv_argv <impl> <port> <group> -> CMD, RUNDIR
  local impl=$1 P=$2 G=${3:-} d f; d=$(install_dir "$impl"); f=$(family "$impl")
  RUNDIR=$WORK; CMD=()
  case $f in
    openssl) CMD=("$d/bin/openssl" s_server -accept 127.0.0.1:$P -cert $CERTS/rsa.crt -key $CERTS/rsa.key -tls1_3
                  -groups "$(group_list "$impl" :)" -www -naccept 1) ;;
    go) CMD=("$d/bin/go_tls" -mode server -addr 127.0.0.1:$P -cert $CERTS/rsa.crt -key $CERTS/rsa.key
             -groups "$(group_list "$impl" ,)") ;;
    gnutls) local pr="NORMAL:-VERS-ALL:+VERS-TLS1.3" g
            for g in $(hybrids_of "$impl"); do pr="$pr:+$(group_name "$impl" "$g")"; done
            CMD=("$d/bin/gnutls-serv" --http -a -p $P --x509certfile=$CERTS/rsa.crt --x509keyfile=$CERTS/rsa.key --priority "$pr") ;;
    nss) CMD=(env LD_LIBRARY_PATH=$d/dist/lib "$d/dist/bin/selfserv" -p $P -d "sql:$(nssdb "$impl")" -n server
              -V tls1.3:tls1.3 -I "$(group_list "$impl" ,)") ;;
    rustls) CMD=("$d/bin/rustls_tls" server 127.0.0.1:$P $CERTS/rsa.crt $CERTS/rsa.pk8.pem "$(group_list "$impl" ,)") ;;
    wolfssl) RUNDIR=$SRC/$impl; [ "$impl" = ref-wolfssl-master ] && RUNDIR=$REF/src/wolfssl
             CMD=("$d/bin/server" -p $P -v 4 -c $CERTS/rsa.crt -k $CERTS/rsa.key -d -g)
             case $G in *MLKEM*) CMD+=(--pqc "$(group_name "$impl" "$G")") ;; esac ;;
  esac
}

NCASE=0
srv_case() {  # srv_case <impl> <group> <client share defect> <repetition>
  NCASE=$((NCASE + 1))
  local impl=$1 G=$2 D=$3 r=$4 P=$((7201 + NCASE % 200)) so=$WORK/tmp/srv_$1.out st=$WORK/tmp/srv_$1.strace
  rm -f "$st" "$so"
  srv_argv "$impl" $P "$G"
  ( cd "$RUNDIR" && exec strace -f -qq -e trace=write,writev,sendto,sendmsg -xx -s 32 -o "$st" "${CMD[@]}" ) > "$so" 2>&1 &
  local ps=$!
  if ! wait_listening $P; then echo "!! [$impl] the server is not listening on $P"; tail -5 "$so"; kill $ps 2>/dev/null; wait $ps 2>/dev/null; return; fi
  echo "----- [server $impl] tls13_peer client: $G, client share: $D (repetition $r)"
  timeout 40 $PY "$PEER" client --port $P --group "$G" --defect "$D" --after-hrr none --timeout 8 2>&1 \
    | grep -E 'RESULT|ALERT|VERIFIED|client share|HelloRetry|recv' | cut -c1-230 | sed 's/^/  client| /'
  sleep 0.3
  pkill -TERM -P $ps 2>/dev/null; kill $ps 2>/dev/null; wait $ps 2>/dev/null
  # alert bytes the server process wrote (record 0x15, version 03 01/03 03, length 2)
  grep -E '\\x15\\x03\\x0[13]\\x00\\x02' "$st" | cut -c1-200 | sed 's/^/  server strace| /'
  grep -i -E 'error|alert|fail|handshake|illegal|bad|invalid|panic|abort|unexpected|key share' "$so" \
    | grep -v -E '^(ACCEPT|-----)' | tail -n 4 | cut -c1-220 | sed 's/^/  server| /'
}

p_srv() {
  local impl=$1 G D r ds
  {
    header "$impl"
    echo "# server side: illegal_parameter (02 2f) required for a malformed client share (RFC 10024 §4.2 and §4.3)"
    echo "# hybrid groups tested: $(hybrids_of "$impl")"
    for G in $(hybrids_of "$impl"); do
      case $G in X25519MLKEM768) ds="normal short extra_end coef ecdhe_zero" ;; *) ds="normal short extra_end coef ecdhe_off_curve ecdhe_06" ;; esac
      for D in $ds; do
        for r in $(seq "$REPS"); do srv_case "$impl" "$G" "$D" "$r"; done
      done
    done
    for G in x25519 secp256r1; do
      case $G in x25519) ds="normal short extra_end ecdhe_zero" ;; *) ds="normal ecdhe_off_curve" ;; esac
      for D in $ds; do for r in $(seq "$REPS"); do srv_case "$impl" "$G" "$D" "$r"; done; done
    done
  } > "$LOGS/srv_$impl$SUFFIX.log" 2>&1
}

# ---------------- CLIENT side: the client <impl> against the tls13_peer.py server ----------------
cli_argv() {  # cli_argv <impl> <group> <port> -> CMD, RUNDIR
  local impl=$1 G=$2 P=$3 n d f; d=$(install_dir "$impl"); f=$(family "$impl")
  n=$(group_name "$impl" "$G")
  RUNDIR=$WORK; CMD=()
  case $f in
    openssl) CMD=("$d/bin/openssl" s_client -connect 127.0.0.1:$P -servername localhost -tls1_3 -groups "$n") ;;
    go) CMD=("$d/bin/go_tls" -mode client -addr 127.0.0.1:$P -groups "$n") ;;
    gnutls) CMD=("$d/bin/gnutls-cli" --insecure -p $P --priority "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+$n" 127.0.0.1) ;;
    nss) CMD=(env LD_LIBRARY_PATH=$d/dist/lib "$d/dist/bin/tstclnt" -h 127.0.0.1 -p $P -o -V tls1.3:tls1.3 -I "$n" -d "sql:$(nssdb "$impl")") ;;
    rustls) CMD=("$d/bin/rustls_tls" client 127.0.0.1:$P "$n") ;;
    wolfssl) RUNDIR=$SRC/$impl; [ "$impl" = ref-wolfssl-master ] && RUNDIR=$REF/src/wolfssl
             CMD=("$d/bin/client" -h 127.0.0.1 -p $P -v 4 -d)
             case $G in *MLKEM*) CMD+=(--pqc "$n") ;; x25519) CMD+=(-t) ;; esac ;;
  esac
}

cli_case() {  # cli_case <impl> <group> <server share defect> <repetition>
  local impl=$1 G=$2 D=$3 r=$4 P=7101 so=$WORK/tmp/cli_srv_$1.out st=$WORK/tmp/cli_$1.strace co=$WORK/tmp/cli_$1.out
  # (the output of the test server is removed too: otherwise wait_ready can see the READY of the previous case
  # before the new process truncates the file, and the client connects before the server listens)
  rm -f "$st" "$co" "$so"
  # --pause 0.5: if the client aborts on reading the ServerHello, its alert arrives before the rest of the flight
  $PY "$PEER" server --port $P --group "$G" --defect "$D" --times 1 --timeout 10 --pause 0.5 --accept-wait 15 --dir "$CERTS" > "$so" 2>&1 &
  local ps=$!
  wait_ready "$so" || { kill $ps 2>/dev/null; return; }
  echo "----- [client $impl] tls13_peer server: $G, server share: $D (repetition $r)"
  cli_argv "$impl" "$G" $P
  ( cd "$RUNDIR" && printf 'GET / HTTP/1.0\r\n\r\n' | timeout 25 strace -f -qq -e trace=write,writev,sendto,sendmsg -xx -s 32 -o "$st" "${CMD[@]}" ) > "$co" 2>&1
  echo "  (the client exited with $?)"
  wait $ps
  grep -E 'RESULT|ALERT|server share|closed|VERIFIED|encrypted record|ERROR' "$so" | cut -c1-260 | sed 's/^/  tls13_peer server| /'
  grep -E '\\x15\\x03\\x0[13]\\x00\\x02' "$st" | cut -c1-200 | sed 's/^/  client strace| /'
  tr -d '\r' < "$co" | grep -v -E '^(-----|[A-Za-z0-9+/=]{40,}$)' | grep -v '^$' | tail -n 4 | cut -c1-220 | sed 's/^/  client| /'
}

p_cli() {
  local impl=$1 G D r ds
  {
    header "$impl"
    echo "# client side: illegal_parameter (02 2f) required for a malformed server share (RFC 10024 §4.2 and §4.3)"
    echo "# hybrid groups tested: $(hybrids_of "$impl")"
    for G in $(hybrids_of "$impl"); do
      case $G in X25519MLKEM768) ds="normal ct_short ct_long extra_end ecdhe_zero" ;; *) ds="normal ct_short ct_long extra_end ecdhe_off_curve ecdhe_06" ;; esac
      for D in $ds; do
        for r in $(seq "$REPS"); do cli_case "$impl" "$G" "$D" "$r"; done
      done
    done
    for G in x25519 secp256r1; do
      case $G in x25519) ds="normal ecdhe_short ecdhe_long ecdhe_zero" ;; *) ds="normal ecdhe_off_curve ecdhe_short ecdhe_long" ;; esac
      for D in $ds; do for r in $(seq "$REPS"); do cli_case "$impl" "$G" "$D" "$r"; done; done
    done
  } > "$LOGS/cli_$impl$SUFFIX.log" 2>&1
}

p_smoke() {
  # Control of the script: tls13_peer.py server against tls13_peer.py client (tests no library)
  {
    header tls13_peer
    local G P=7301
    for G in $ALL_HYBRIDS x25519 secp256r1; do
      $PY "$PEER" server --port $P --group "$G" --defect normal --times 1 --timeout 10 --dir "$CERTS" > "$WORK/tmp/smoke.out" 2>&1 &
      local ps=$!
      wait_ready "$WORK/tmp/smoke.out"
      echo "----- smoke $G"
      timeout 30 $PY "$PEER" client --port $P --group "$G" --defect normal --timeout 8 2>&1 | grep RESULT | sed 's/^/  client| /'
      wait $ps
      grep RESULT "$WORK/tmp/smoke.out" | sed 's/^/  server| /'
    done
  } > "$LOGS/smoke.log" 2>&1
  cat "$LOGS/smoke.log"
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
