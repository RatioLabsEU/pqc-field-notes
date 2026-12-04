#!/usr/bin/env bash
# Runs the cases inside a network namespace of its own in which only `lo` exists.
# Usage: bash run.sh <impl> [<impl> ...]
#   impl: openssh libssh-ossl libssh-native dropbear go russh asyncssh paramiko wolfssh otp libssh2
#   variables: SIDE=client|server|both (side under test; default both), REPS=2, METHODS="..." (to restrict),
#              DEFECTS="..." (to restrict), SUFFIX=... (log name)
# Needs what build.sh leaves in /tmp/d_ssh. Logs in /tmp/d_ssh/logs/<impl>_<side><suffix>.log
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -z "${IN_NETNS:-}" ]; then exec unshare -rn env IN_NETNS=1 bash "$0" "$@"; fi
ip link set lo up
D=/tmp/d_ssh; I=$D/inst; L=$D/logs; P=$HERE/ssh_peer.py
PYV=$D/venv/bin/python
PY="$PYV -I"
export TMPDIR=$D/tmp HOME=$D/home LIBOQS_SO=$I/liboqs/lib/liboqs.so LD_LIBRARY_PATH=$I/liboqs/lib
mkdir -p "$L" "$D/tmp" "$D/home"
chmod 600 "$D/keys/ed25519"
mkdir -p "$D/keys/otp"; [ -f "$D/keys/otp/ssh_host_ed25519_key" ] || cp "$D/keys/ed25519" "$D/keys/otp/ssh_host_ed25519_key"
SIDE=${SIDE:-both}; REPS=${REPS:-2}; SUFFIX=${SUFFIX:-}
PEER_PORT=${PEER_PORT:-6501}   # our test server
IMPL_PORT=${IMPL_PORT:-6601}   # server under test

now() { TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S'; }
header() {
  echo "# $(now) CET · $(uname -srm) · network interfaces: $(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')"
  for f in "$@"; do [ -f "$I/$f/VERSION" ] && echo "# $(cat "$I/$f/VERSION" | tr '\n' ' ')"; done
  echo "# test peer: python $($PYV -V 2>&1 | cut -d' ' -f2); $(grep -E '^(cryptography|asyncssh|paramiko)==' "$I/venv_freeze.txt" | tr '\n' ' '); $(cat "$I/liboqs/VERSION")"
}
version_of() { case $1 in libssh-ossl|libssh-native|openssh|dropbear|go|russh|wolfssh|otp|libssh2) echo "$1";; *) echo "";; esac; }

methods() {
  case $1 in
    openssh) echo "mlkem768x25519-sha256 mlkem768nistp256-sha256 sntrup761x25519-sha512 curve25519-sha256 ecdh-sha2-nistp256";;
    libssh-ossl|asyncssh) echo "mlkem768x25519-sha256 mlkem768nistp256-sha256 mlkem1024nistp384-sha384 sntrup761x25519-sha512 curve25519-sha256 ecdh-sha2-nistp256 ecdh-sha2-nistp384";;
    libssh-native) echo "mlkem768x25519-sha256 mlkem768nistp256-sha256 mlkem1024nistp384-sha384 sntrup761x25519-sha512 curve25519-sha256 ecdh-sha2-nistp256";;
    dropbear) echo "mlkem768x25519-sha256 sntrup761x25519-sha512 curve25519-sha256 ecdh-sha2-nistp256";;
    go|russh) echo "mlkem768x25519-sha256 curve25519-sha256 ecdh-sha2-nistp256";;
    paramiko) echo "mlkem768x25519-sha256 curve25519-sha256@libssh.org ecdh-sha2-nistp256";;   # Paramiko only uses the old name
    wolfssh) echo "mlkem768x25519-sha256 mlkem768nistp256-sha256 mlkem1024nistp384-sha384 curve25519-sha256 ecdh-sha2-nistp256 ecdh-sha2-nistp384";;
    otp) echo "mlkem768x25519-sha256 curve25519-sha256 ecdh-sha2-nistp256";;
    libssh2) echo "mlkem768x25519-sha256 mlkem768nistp256-sha256 mlkem1024nistp384-sha384 curve25519-sha256 ecdh-sha2-nistp256 ecdh-sha2-nistp384";;
  esac
}
defects() {  # <side under test> <method>
  case $2 in
    mlkem*x25519*) [ "$1" = client ] && echo "normal pq_short pq_long trailing cl_zero" \
                                     || echo "normal pq_short pq_long trailing coef3329 coef4095 cl_zero";;
    mlkem*nistp*)  [ "$1" = client ] && echo "normal pq_short pq_long trailing cl_offcurve cl_compressed" \
                                     || echo "normal pq_short pq_long trailing coef3329 coef4095 cl_offcurve cl_compressed";;
    sntrup*)       echo "normal pq_short pq_long trailing cl_zero";;
    curve25519*)   echo "normal cl_short cl_long cl_zero";;
    ecdh-*)        echo "normal cl_short cl_long cl_offcurve cl_compressed";;
  esac
}

wait_ready() {  # <log> : waits for the READY line (our own programs)
  for _ in $(seq 150); do grep -q READY "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "!! did not start:"; cat "$1"; return 1
}
wait_port() {  # <port> : waits until something is listening (without connecting)
  for _ in $(seq 150); do ss -Hltn "sport = :$1" | grep -q . && return 0; sleep 0.1; done
  echo "!! nobody listening on $1"; return 1
}

# Filter for the logs of each implementation: removes the noise and always leaves the RESULT_ lines at the end.
filter_impl() {  # <impl> <file>
  local impl=$1 f=$2
  case $impl in
    openssh) grep -E 'kex: algorithm|SSH2_MSG_KEX_ECDH|SSH2_MSG_NEWKEYS|Server host key|ssh_dispatch_run_fatal|fatal|rror|incorrect|invalid|Disconnect|disconnect|Connection (closed|reset)|banner exchange|kex_exchange|sshd-session|Bad|exit code' "$f" \
               | grep -v -E 'debug3: (send packet|receive packet)' | head -25 ;;
    libssh-*) grep -v -E 'RESULT_|ssh_socket_|ssh_poll|packet_write|ssh_packet_socket_callback|ssh_set_|ssh_bind_|ssh_known_hosts|ssh_config|ssh_options' "$f" | head -40 ;;
    russh|asyncssh|paramiko) grep -v -E 'RESULT_|DEBUG russh::(cipher|sshbuffer)|Sending|Received|^asyncio' "$f" | cut -c1-400 | head -30 ;;
    *) grep -v RESULT_ "$f" | head -30 ;;
  esac
  grep -E 'RESULT_' "$f" | cut -c1-600
}

# ---------- client under test against our server ----------
run_client_impl() {  # <impl> <port> <method>
  local impl=$1 pt=$2 m=$3 cl=$D/tmp/cli_impl_$$.log
  case $impl in
    openssh)
      timeout 25 "$I/openssh/bin/ssh" -F /dev/null -vvv -o KexAlgorithms="$m" -o HostKeyAlgorithms=ssh-ed25519,ecdsa-sha2-nistp256 \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o GlobalKnownHostsFile=/dev/null -o BatchMode=yes \
        -o ConnectTimeout=10 -p "$pt" nobody@127.0.0.1 true < /dev/null > "$cl" 2>&1 ;;
    libssh-ossl|libssh-native)
      timeout 25 "$I/bin/libssh_driver_$impl" client "$pt" "$m" > "$cl" 2>&1 ;;
    dropbear)
      timeout 25 "$I/dropbear/bin/dbclient" -y -y -p "$pt" nobody@127.0.0.1 true < /dev/null > "$cl" 2>&1 ;;
    go)
      timeout 25 "$I/go/go_ssh" client "$pt" "$m" > "$cl" 2>&1 ;;
    russh)
      RUST_LOG=debug timeout 25 "$I/russh/russh_ssh" client "$pt" "$m" > "$cl" 2>&1 ;;
    asyncssh|paramiko)
      timeout 25 $PY "$HERE/py_driver.py" "$impl" client "$pt" "$m" > "$cl" 2>&1 ;;
    wolfssh)
      # the example program looks for its keys relative to the wolfSSH root; it has no KEX option (it negotiates ours)
      ( cd "$D/src/wolfssh" && timeout 25 "$I/wolfssh/bin/client" -h 127.0.0.1 -p "$pt" -u jill -P upthehill -x ) > "$cl" 2>&1 ;;
    otp)
      timeout 25 "$I/otp/bin/escript" "$HERE/otp_driver.escript" client "$pt" "$m" > "$cl" 2>&1 ;;
    libssh2)
      timeout 25 "$I/bin/libssh2_driver" "$pt" "$m" > "$cl" 2>&1 ;;
  esac
  echo "(exit code $?)" >> "$cl"
  filter_impl "$impl" "$cl"
}
case_client() {  # <impl> <method> <defect> <rep>
  local impl=$1 m=$2 df=$3 r=$4 sl=$D/tmp/srv_peer_$$.log
  $PY "$P" server --port $PEER_PORT --method "$m" --defect "$df" --count 1 --timeout 10 --accept-timeout 30 > "$sl" 2>&1 &
  local peer_pid=$!
  wait_ready "$sl" || { kill $peer_pid 2>/dev/null; return; }
  echo "----- [$impl, client under test] $m, test server defect: $df (repetition $r)"
  run_client_impl "$impl" $PEER_PORT "$m" | sed 's/^/  client| /'
  wait $peer_pid
  sed 's/^/  peer| /' "$sl"
}

# ---------- server under test against our client ----------
start_server_impl() {  # <impl> <method> <log> ; sets SRV_PID
  local impl=$1 m=$2 log=$3
  case $impl in
    openssh)
      # user 1000 inside a nested user namespace: sshd without privileges, without chroot or change of user
      unshare --map-user=1000 --map-group=1000 "$I/openssh/sbin/sshd" -D -e -f /dev/null -p $IMPL_PORT -o ListenAddress=127.0.0.1 \
        -o HostKey="$D/keys/ed25519" -o KexAlgorithms="$m" -o PidFile=none -o LogLevel=DEBUG3 -o PerSourcePenalties=no \
        -o StrictModes=no -o PasswordAuthentication=no -o KbdInteractiveAuthentication=no > "$log" 2>&1 &
      SRV_PID=$!; wait_port $IMPL_PORT ;;
    libssh-ossl|libssh-native)
      "$I/bin/libssh_driver_$impl" server $IMPL_PORT "$m" "$D/keys/ed25519" 1 > "$log" 2>&1 &
      SRV_PID=$!; wait_ready "$log" ;;
    dropbear)
      # (built without syslog: it logs to stderr without -E)
      "$I/dropbear/bin/dropbear" -F -s -r "$D/keys/dropbear_ed25519" -p 127.0.0.1:$IMPL_PORT > "$log" 2>&1 &
      SRV_PID=$!; wait_port $IMPL_PORT ;;
    go)
      "$I/go/go_ssh" server $IMPL_PORT "$m" 1 > "$log" 2>&1 &
      SRV_PID=$!; wait_ready "$log" ;;
    russh)
      RUST_LOG=debug "$I/russh/russh_ssh" server $IMPL_PORT "$m" 1 > "$log" 2>&1 &
      SRV_PID=$!; wait_ready "$log" ;;
    asyncssh|paramiko)
      $PY "$HERE/py_driver.py" "$impl" server $IMPL_PORT "$m" 1 > "$log" 2>&1 &
      SRV_PID=$!; wait_ready "$log" ;;
    wolfssh)
      # -E: the examples' ECDSA P-256 host key; -1: a single connection; -x: KEX list
      ( cd "$D/src/wolfssh" && exec "$I/wolfssh/bin/echoserver" -1 -E -p $IMPL_PORT -x "$m" ) > "$log" 2>&1 &
      SRV_PID=$!; wait_port $IMPL_PORT ;;
    otp)
      "$I/otp/bin/escript" "$HERE/otp_driver.escript" server $IMPL_PORT "$m" "$D/keys/otp" > "$log" 2>&1 &
      SRV_PID=$!; wait_ready "$log" ;;
  esac
}
case_server() {  # <impl> <method> <defect> <rep>
  local impl=$1 m=$2 df=$3 r=$4 sl=$D/tmp/srv_impl_$$.log
  SRV_PID=
  start_server_impl "$impl" "$m" "$sl" || { [ -n "$SRV_PID" ] && kill $SRV_PID 2>/dev/null; cat "$sl"; return; }
  echo "----- [$impl, server under test] $m, test client defect: $df (repetition $r)"
  timeout 40 $PY "$P" client --port $IMPL_PORT --method "$m" --defect "$df" --timeout 10 2>&1 | sed 's/^/  peer| /'
  for _ in $(seq 30); do kill -0 $SRV_PID 2>/dev/null || break; sleep 0.1; done
  kill $SRV_PID 2>/dev/null; wait $SRV_PID 2>/dev/null
  filter_impl "$impl" "$sl" | sed 's/^/  server| /'
}

for impl in "$@"; do
  for side in client server; do
    [ "$SIDE" = both ] || [ "$SIDE" = $side ] || continue
    [ "$impl" = libssh2 ] && [ $side = server ] && continue   # libssh2 only has a client
    {
      header $(version_of "$impl")
      echo "# implementation: $impl · side under test: $side · repetitions: $REPS"
      for r in $(seq "$REPS"); do
        for m in ${METHODS:-$(methods "$impl")}; do
          for df in ${DEFECTS:-$(defects $side "$m")}; do
            case $df in
              cl_zero) [[ $m == *x25519* || $m == curve25519* ]] || continue;;
              cl_offcurve|cl_compressed) [[ $m == *nistp* ]] || continue;;
              coef*) [[ $m == mlkem* ]] || continue;;
              pq_*) [[ $m == mlkem* || $m == sntrup* ]] || continue;;
            esac
            "case_$side" "$impl" "$m" "$df" "$r"
          done
        done
      done
      echo "# end $(now)"
    } > "$L/${impl}_${side}${SUFFIX}.log" 2>&1
    echo "$(now) done $impl $side: $(grep -c 'RESULT' "$L/${impl}_${side}${SUFFIX}.log") RESULT lines"
  done
done
