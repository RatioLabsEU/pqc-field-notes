#!/usr/bin/env bash
# Corroboration of the only case in which an implementation does not abort: the Dropbear server given an ML-KEM
# encapsulation key with a coefficient out of range (RFC 10042 §2.1 and FIPS 203 §7.2).
# Two versions (2026.94 and the main branch), three repetitions per case, the normal case as a control, and a second
# capture, with strace, of what the Dropbear process writes to the socket.
# Usage: bash repro_dropbear.sh            (inside a network namespace of its own in which only `lo` exists)
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -z "${IN_NETNS:-}" ]; then exec unshare -rn env IN_NETNS=1 bash "$0" "$@"; fi
ip link set lo up
D=/tmp/d_ssh; I=$D/inst; L=$D/logs; P=$HERE/ssh_peer.py; PY="$D/venv/bin/python -I"
export TMPDIR=$D/tmp
IMPL_PORT=6621
now() { TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S'; }
{
  echo "# $(now) CET · $(uname -srm) · network interfaces: $(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')"
  for v in dropbear dropbear-main; do echo "# $(cat "$I/$v/VERSION")"; done
  for v in dropbear dropbear-main; do
    for df in normal coef3329 coef4095; do
      for r in 1 2 3; do
        st=$D/tmp/strace_db_$$.txt; sl=$D/tmp/db_$$.log
        strace -f -qq -e trace=write,writev,sendto,sendmsg -xx -s 4096 -o "$st" \
          "$I/$v/bin/dropbear" -F -s -r "$D/keys/dropbear_ed25519" -p 127.0.0.1:$IMPL_PORT > "$sl" 2>&1 &
        spid=$!
        for _ in $(seq 150); do ss -Hltn "sport = :$IMPL_PORT" | grep -q . && break; sleep 0.1; done
        dpid=$(pgrep -P $spid -x dropbear | head -1)
        echo "----- [$v, server under test] mlkem768x25519-sha256, test client defect: $df (repetition $r)"
        timeout 40 $PY "$P" client --port $IMPL_PORT --method mlkem768x25519-sha256 --defect "$df" --timeout 10 2>&1 \
          | grep -E 'coefficient|C_INIT|REPLY|signature|NEWKEYS|RESULT|DISCONNECT' | sed 's/^/  peer| /'
        # Dropbear is terminated (not strace): strace ends by itself once it has no processes left to follow
        sleep 0.5; [ -n "$dpid" ] && kill $dpid 2>/dev/null
        timeout 10 tail --pid=$spid -f /dev/null; kill $spid 2>/dev/null; wait $spid 2>/dev/null
        sed 's/^/  dropbear| /' "$sl" | grep -v 'Not backgrounding' | head -5
        # unencrypted packets written by Dropbear (with writev): length(4) padding(1) type(1).
        # 0x14 = 20 (KEXINIT), 0x1f = 31 (REPLY), 0x15 = 21 (NEWKEYS)
        grep -E 'writev?\([0-9]+, (\[\{iov_base=)?"\\x00\\x00' "$st" \
          | sed -E 's/^([0-9]+) (writev?)\(([0-9]+), (\[\{iov_base=)?"((\\x[0-9a-f]{2}){1,24}).*/  dropbear strace| pid \1 \2 fd \3: \5 .../' | head -6
        rm -f "$st" "$sl"
      done
    done
  done
  echo "# end $(now)"
} > "$L/dropbear_corroboration.log" 2>&1
grep -c RESULT "$L/dropbear_corroboration.log"
