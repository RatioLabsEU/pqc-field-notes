#!/usr/bin/env bash
# Hybrid key exchange tests · CLIENT-SIDE tests. Usage: bash clients.sh <impl> [<impl> ...]
# Runs inside `unshare -rn` (only lo). For each implementation with a command-line client (or with our own program
# for Go and rustls), each hybrid group it offers and each case of bad_server.py, bad_server.py is started on
# 127.0.0.1:5443, the client is launched and its reaction is recorded.
# Appended at the end of $LOGS/<impl>.log ("CLIENT SIDE" section).
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -z "${IN_NETNS:-}" ]; then
  exec unshare -rn env IN_NETNS=1 bash "$0" "$@"
fi
ip link set lo up
. "$HERE/common.sh"
. "$HERE/servers.sh"
PY=$WORK/venv/bin/python
export PM=5443
REPS=${REPS:-2}
CASES=${CASES:-"control ct_short ct_long ecdhe_only ecdhe_invalid ecdhe_06"}

# Group name in each client's syntax
group_name() {  # group_name <impl> <tlslite group>
  local i=$1 g=$2
  case $i in
    openssl-*|wolfssl|go|rustls) echo "$g" ;;
    boringssl) echo "$g" ;;
    nss) echo "$g" | tr 'A-Z' 'a-z' ;;
    botan) case $g in X25519MLKEM768) echo x25519/ML-KEM-768;; SecP256r1MLKEM768) echo secp256r1/ML-KEM-768;; SecP384r1MLKEM1024) echo secp384r1/ML-KEM-1024;; esac ;;
    gnutls) case $g in X25519MLKEM768) echo GROUP-X25519-MLKEM768;; SecP256r1MLKEM768) echo GROUP-SECP256R1-MLKEM768;; SecP384r1MLKEM1024) echo GROUP-SECP384R1-MLKEM1024;; esac ;;
  esac
}

run_client() {  # run_client <impl> <group name>
  local i=$1 n=$2
  case $i in
    openssl-*) "$INST/$i/bin/openssl" s_client -connect 127.0.0.1:$PM -groups "$n" -tls1_3 -brief ;;
    boringssl) "$INST/boringssl/bin/bssl" client -connect 127.0.0.1:$PM -curves "$n" -min-version tls1.3 ;;
    wolfssl) (cd "$SRC/wolfssl" && "$INST/wolfssl/bin/client" -h 127.0.0.1 -p $PM -v 4 --pqc "$n" -d) ;;
    go) "$INST/go/bin/go_tls" -mode client -addr 127.0.0.1:$PM -groups "$n" ;;
    rustls) "$INST/rustls/bin/rustls_tls" client 127.0.0.1:$PM "$n" ;;
    nss) LD_LIBRARY_PATH="$INST/nss/dist/lib" "$INST/nss/dist/bin/tstclnt" -h 127.0.0.1 -p $PM -o -V tls1.3:tls1.3 -I "$n" -d "sql:$WORK/nssdb" ;;
    botan) printf 'key_exchange_groups = %s\nkey_exchange_groups_to_offer = %s\nallow_tls12 = false\n' "$n" "$n" > "$TMPDIR/botan_cli.txt"
           "$INST/botan/bin/botan" tls_client 127.0.0.1 --port=$PM --policy="$TMPDIR/botan_cli.txt" --skip-system-cert-store \
             --ignore-cert-error --skip-hostname-check ;;
    gnutls) LD_LIBRARY_PATH="$INST/gnutls/lib:$INST/leancrypto/lib:$INST/nettle/lib" "$INST/gnutls/bin/gnutls-cli" --insecure -p $PM \
              --priority "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+$n" 127.0.0.1 ;;
  esac
}

full_handshake() {  # full handshake against tlslite_long_share_server.py, normal and with one extra byte at the end
  local impl=$1 L="$LOGS/$1.log" g n tl mode r rc res
  echo -e "\n== CLIENT SIDE, full handshake with tlslite_long_share_server.py (tlslite-ng) on 127.0.0.1:5444; $REPS repetitions $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M') CET" >> "$L"
  echo "   normal -> the handshake completes; long (server share with one extra 0x00 byte at the end) -> the client must abort with illegal_parameter" >> "$L"
  IFS=, read -ra gs <<< "${CLIENT_GROUPS[$impl]:-${HYBRID_GROUPS[$impl]}}"
  for g in "${gs[@]}"; do
    n=$(group_name "$impl" "$g"); tl=$(echo "$g" | tr 'A-Z' 'a-z')
    for mode in normal long; do
      for r in $(seq 1 "$REPS"); do
        "$PY" "$HERE/tlslite_long_share_server.py" 5444 "$CERTS/rsa.crt" "$CERTS/rsa.key" --group "$tl" \
          $([ $mode = normal ] && echo --normal) > "$TMPDIR/tl_$impl.out" 2>&1 &
        ps=$!
        for _ in $(seq 50); do grep -q READY "$TMPDIR/tl_$impl.out" 2>/dev/null && break; sleep 0.1; done
        PM=5444 timeout 20 bash -c "$(declare -f run_client); run_client '$impl' '$n'" < /dev/null > "$TMPDIR/cli_$impl.out" 2>&1
        rc=$?
        wait $ps
        res=$(grep RESULT "$TMPDIR/tl_$impl.out" | sed 's/.*RESULT: //')
        echo "-- [$g] $mode rep $r: tlslite_server: ${res:-(no connection from the client)}; client exited with $rc" >> "$L"
        tail -n 2 "$TMPDIR/cli_$impl.out" | tr -d '\r' | cut -c1-200 | sed 's/^/     client> /' >> "$L"
      done
    done
  done
}

for impl in "$@"; do
  L="$LOGS/$impl.log"
  if [ -n "${ONLY_FULL:-}" ]; then full_handshake "$impl"; echo "done full $impl"; continue; fi
  {
    echo
    echo "== CLIENT SIDE (bad_server.py on 127.0.0.1:$PM; $REPS repetitions per case) $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M') CET"
    echo "   Requires: control -> the client continues the handshake; ct_short/ct_long/ecdhe_only -> illegal_parameter"
    echo "   (RFC 10024 §4.2: \"the client MUST check if the ciphertext length matches the selected group and abort"
    echo "   with an illegal_parameter alert if it fails\"); ecdhe_invalid -> illegal_parameter (RFC 10024 §4.2 and §4.3)."
  } >> "$L"
  IFS=, read -ra gs <<< "${CLIENT_GROUPS[$impl]:-${HYBRID_GROUPS[$impl]}}"
  for g in "${gs[@]}"; do
    n=$(group_name "$impl" "$g")
    for case_ in $CASES; do
      [ "$case_" = ecdhe_06 ] && [ "$g" = X25519MLKEM768 ] && continue
      for r in $(seq 1 "$REPS"); do
        "$PY" "$HERE/bad_server.py" --port $PM --group "$g" --case "$case_" --times 1 > "$TMPDIR/srv_$impl.out" 2>&1 &
        ps=$!
        for _ in $(seq 50); do grep -q READY "$TMPDIR/srv_$impl.out" 2>/dev/null && break; sleep 0.1; done
        timeout 20 bash -c "$(declare -f run_client); run_client '$impl' '$n'" < /dev/null > "$TMPDIR/cli_$impl.out" 2>&1
        rc=$?
        wait $ps
        res=$(grep RESULT "$TMPDIR/srv_$impl.out" | sed 's/.*RESULT //')
        echo "-- [$g] $case_ rep $r: bad_server: ${res:-(no connection from the client)}; client exited with $rc" >> "$L"
        grep -v RESULT "$TMPDIR/srv_$impl.out" | grep -v '^READY' | sed 's/^/     /' >> "$L"
        tail -n 4 "$TMPDIR/cli_$impl.out" | tr -d '\r' | cut -c1-220 | sed 's/^/     client> /' >> "$L"
      done
    done
  done
  full_handshake "$impl"
  echo "done client $impl"
done
