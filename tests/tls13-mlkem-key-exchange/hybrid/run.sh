#!/usr/bin/env bash
# Hybrid key exchange tests · runs the SERVER-SIDE tests against each implementation.
# Usage: bash run.sh <impl> [<impl> ...]
# It re-executes itself inside `unshare -rn` (a network namespace of its own, only lo).
# For each impl: starts its server on 127.0.0.1, runs two full rounds of tlsfuzzer test-tls13-mlkem.py (-n 0: every
# conversation, including the 768/1024 coefficient positions), test-no-mlkem-in-old-tls.py if the server accepts
# TLS 1.2, and two rounds of our own cases (server_cases.py). Log: $LOGS/<impl>.log; case detail: $LOGS/<impl>.jsonl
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
TLSF=$SRC/tlsfuzzer
ROUNDS=${ROUNDS:-2}

# Removes from the tlsfuzzer output the conversations that pass ("name ..." followed by "OK")
filter_ok() {
  awk '/ \.\.\.$/ {if(p!="")print p; p=$0; next}
       p!="" && /^OK$/ {p=""; s=1; next}
       s && /^$/ {s=0; next}
       {if(p!=""){print p; p=""} s=0; print}
       END{if(p!="")print p}'
}

header() {
  local impl=$1
  echo "# Date: $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M') CET"
  echo "# Machine: $(uname -s) $(uname -m), $(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //'), $(nproc) cores"
  echo "# Network: everything inside 'unshare -rn' (own network namespace with only lo); server on 127.0.0.1:${PORT[$impl]}"
  sed 's/^/# Implementation: /' "$INST/$impl/VERSION"
  sed 's/^/# Tools: /' "$INST/tools/VERSION"
  echo "# Hybrid groups enabled in the server: ${HYBRID_GROUPS[$impl]}"
  echo "# Rounds: $ROUNDS of tlsfuzzer (-n 0) and $ROUNDS of our own cases"
  echo
}

tlsf_kems() { echo "$1" | tr 'A-Z' 'a-z'; }

for impl in "$@"; do
  L="$LOGS/$impl.log"
  kems=$(tlsf_kems "${HYBRID_GROUPS[$impl]}")
  if [ -n "${ONLY_HANDSHAKES:-}" ]; then
    # only the full-handshake controls, appended to the existing log
    echo -e "\n== (appended $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M') CET, server restarted with the same command)" >> "$L"
    start_server "$impl" >> "$L" 2>&1 || { echo "DOES NOT START $impl" | tee -a "$L"; continue; }
  else
  header "$impl" > "$L"
  rm -f "$LOGS/$impl.jsonl"
  if ! start_server "$impl" >> "$L" 2>&1; then echo "DOES NOT START $impl" | tee -a "$L"; continue; fi
  echo "== server: $(tr '\0' ' ' < /proc/$SERVER_PID/cmdline 2>/dev/null)" >> "$L"
  for r in $(seq 1 "$ROUNDS"); do
    echo "== tlsfuzzer test-tls13-mlkem.py, round $r: -h 127.0.0.1 -p ${PORT[$impl]} --kems $kems -n 0 ${MLKEM_FLAGS[$impl]:-}" >> "$L"
    (cd "$TLSF" && PYTHONPATH="$TLSF" timeout 1800 "$PY" scripts/test-tls13-mlkem.py -h 127.0.0.1 -p "${PORT[$impl]}" \
       --kems "$kems" -n 0 ${MLKEM_FLAGS[$impl]:-} 2>&1) | filter_ok >> "$L"
    echo >> "$L"
  done
  if [ "${TLS12[$impl]:-0}" = 1 ]; then
    for r in $(seq 1 "$ROUNDS"); do
      echo "== tlsfuzzer test-no-mlkem-in-old-tls.py, round $r: -h 127.0.0.1 -p ${PORT[$impl]} ${OLDTLS_FLAGS[$impl]:-}" >> "$L"
      (cd "$TLSF" && PYTHONPATH="$TLSF" timeout 600 "$PY" scripts/test-no-mlkem-in-old-tls.py -h 127.0.0.1 -p "${PORT[$impl]}" \
         ${OLDTLS_FLAGS[$impl]:-} 2>&1) | filter_ok >> "$L"
      echo >> "$L"
    done
  fi
  echo "== own cases (server_cases.py), $ROUNDS rounds" >> "$L"
  "$PY" "$HERE/server_cases.py" --port "${PORT[$impl]}" --groups "${HYBRID_GROUPS[$impl]}" --rounds "$ROUNDS" \
     --json "$LOGS/$impl.jsonl" >> "$L" 2>&1
  echo "== full handshake with the point in hybrid encoding 0x06/0x07 (hybrid_point_handshake.py, tlsfuzzer)" >> "$L"
  for g in secp256r1mlkem768 secp384r1mlkem1024 secp256r1; do
    case ",$(tlsf_kems "${HYBRID_GROUPS[$impl]}"),secp256r1," in *",$g,"*) ;; *) continue ;; esac
    for r in $(seq 1 "$ROUNDS"); do
      echo "-- $g round $r: $(cd "$TLSF" && PYTHONPATH="$TLSF" timeout 60 "$PY" "$HERE/hybrid_point_handshake.py" "${PORT[$impl]}" $g 2>&1 | tr '\n' ' ')" >> "$L"
    done
  done
  fi
  echo "== control: valid full handshake with tlsfuzzer, without and with HRR (valid_handshake.py)" >> "$L"
  for g in $(echo "$kems" | tr ',' ' '); do
    for mode in "" hrr; do
      ck=""; [ "$mode" = hrr ] && [ "${MLKEM_FLAGS[$impl]:-}" = "--cookie" ] && ck=cookie
      for r in $(seq 1 "$ROUNDS"); do
        echo "-- $g ${mode:-direct} round $r: $(cd "$TLSF" && PYTHONPATH="$TLSF" timeout 60 "$PY" "$HERE/valid_handshake.py" "${PORT[$impl]}" $g $mode $ck 2>&1 | grep RESULT)" >> "$L"
      done
    done
  done
  stop_server
  echo "== end $(TZ=Europe/Madrid date '+%d-%m-%Y %H:%M') CET" >> "$L"
  echo "done $impl: $L"
done
