#!/usr/bin/env bash
# NSS build probe (not a test case): why does tstclnt not generate the MLKEM1024 key?
# Runs tstclnt against tls13_peer.py (normal handshake) with pure MLKEM1024 and with the hybrid secp384r1mlkem1024,
# with the database as it is and with -D (no database). Inside a network namespace of its own (lo only).
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -z "${IN_NETNS:-}" ]; then exec unshare -rn env IN_NETNS=1 bash "$0" "$@"; fi
ip link set lo up
B=/tmp/tls13-pure; I=$B/inst; C=$B/certs; T=$HERE/tls13_peer.py; PY="$B/venv/bin/python -I"
NSSLIB=$I/nss/dist/lib
export TMPDIR=$B/tmp
P=6401
for G in MLKEM1024 SecP384r1MLKEM1024; do
  for mode in db nodb; do
    $PY "$T" server --port $P --group "$G" --defect normal --times 1 --timeout 8 --accept-wait 10 --dir "$C" > "$B/tmp/nss_probe.out" 2>&1 &
    ps=$!
    sleep 1
    n=$G; [ "$G" = SecP384r1MLKEM1024 ] && n=secp384r1mlkem1024
    echo "----- tstclnt -I $n ($mode)"
    if [ $mode = db ]; then
      LD_LIBRARY_PATH=$NSSLIB timeout 15 "$I/nss/dist/bin/tstclnt" -h 127.0.0.1 -p $P -o -V tls1.3:tls1.3 -I "$n" -d sql:$B/nssdb < /dev/null 2>&1 | tail -3
    else
      LD_LIBRARY_PATH=$NSSLIB timeout 15 "$I/nss/dist/bin/tstclnt" -h 127.0.0.1 -p $P -o -V tls1.3:tls1.3 -I "$n" -D < /dev/null 2>&1 | tail -3
    fi
    wait $ps
    grep RESULT "$B/tmp/nss_probe.out"
    P=$((P + 1))
  done
done
