#!/usr/bin/env bash
# ML-DSA authentication in TLS 1.3 (draft-ietf-tls-mldsa-06, RFC 9881, RFC 9846 §4.5.2) · defined cases, not fuzzing.
# Everything runs inside a network namespace of its own (`unshare -rn`) in which only `lo` (127.0.0.1) exists.
# Usage: bash run.sh <step> [<step> ...]
#   prepare        NSS databases with the roots and the leaves
#   smoke          tls13_mldsa_peer.py against itself (check of the script) and check of the defective signatures
#   cli:<impl>     the CLIENT <impl> against the tls13_mldsa_peer.py server (server certificate/CertificateVerify altered)
#   srv:<impl>     the SERVER <impl>, with client authentication required, against the tls13_mldsa_peer.py client
#   impl: openssl-master openssl-3.6 openssl-3.5 boringssl gnutls go rustls nss wolfssl wolfssl-5.9.4
# REPS=2 by default. Logs in /tmp/tls13-mldsa/logs/{cli,srv}_<impl>.log. Uses the OpenSSL, BoringSSL and NSS builds of
# ../tls13-mlkem-key-exchange/pure/build.sh in /tmp/tls13-pure (read only) and what build.sh leaves in /tmp/tls13-mldsa.
# CASES="cert defect sigalgs scheme;..." replaces the case list and SUFFIX=_x is appended to the log names (build probes).
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
set -uo pipefail
HERE=$(cd "$(dirname "$0")" && pwd)
if [ -z "${IN_NETNS:-}" ]; then exec unshare -rn env IN_NETNS=1 bash "$0" "$@"; fi
ip link set lo up
W=/tmp/tls13-mldsa; PURE=/tmp/tls13-pure; I=$W/inst; L=$W/logs; C=$W/certs; T=$HERE/tls13_mldsa_peer.py
PY="$W/venv/bin/python -I"
NSSLIB=$PURE/inst/nss/dist/lib; NSSBIN=$PURE/inst/nss/dist/bin
export TMPDIR=$W/tmp
REPS=${REPS:-2}
SIGALGS_ALL="mldsa44:mldsa65:mldsa87:ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:rsa_pss_rsae_sha256"
SIGALGS_LIMITED="mldsa65:ecdsa_secp256r1_sha256"
mkdir -p "$L" "$W/tmp"

now() { TZ=Europe/Madrid date '+%d-%m-%Y %H:%M:%S'; }
vdir() { case $1 in openssl-*|boringssl|nss) echo "$PURE/inst/$1";; *) echo "$I/$1";; esac; }
header() {
  echo "# $(now) CET · $(uname -srm) · network interfaces: $(ip -o link | awk -F': ' '{print $2}' | tr '\n' ' ')"
  local v; v=$(vdir "$1"); [ -f "$v/VERSION" ] && echo "# $(cat "$v/VERSION")"
  echo "# tls13_mldsa_peer.py sha256 $(sha256sum "$T" | cut -c1-16)...; python $($W/venv/bin/python -V 2>&1 | cut -d' ' -f2); $(grep -i -E '^(cryptography|dilithium-py)==' "$I/venv_freeze.txt" | tr '\n' ' ')"
}
wait_ready() {
  for _ in $(seq 150); do grep -q READY "$1" 2>/dev/null && return 0; sleep 0.1; done
  echo "!! the test server did not start:"; cat "$1"; return 1
}
wait_listen() {  # without connecting
  local h; h=$(printf '%04X' "$1")
  for _ in $(seq 200); do
    grep -q -E ":$h [0-9A-F]+:0000 0A " /proc/net/tcp /proc/net/tcp6 2>/dev/null && return 0
    sleep 0.1
  done
  return 1
}

# ------------- cases: "<cert> <defect> <sigalgs: all|limited> <scheme, or - for the one of the key>" -------------
cases() {
  local n d v
  # CASES="cert defect sigalgs scheme;..." replaces the list (build probes; their logs go to another name)
  if [ -n "${CASES:-}" ]; then printf '%s\n' "$CASES" | tr ';' '\n'; return; fi
  for n in 44 65 87; do
    for d in normal sig_short sig_long sig_long16 ctx hash; do echo "leaf$n $d all -"; done
    for v in _null_spki _null_sig _ku; do echo "leaf$n$v normal all -"; done
  done
  # scheme of another ML-DSA level than the key of the certificate (the signature is made with the key)
  echo "leaf44 normal all mldsa65"
  echo "leaf65 normal all mldsa44"
  echo "leaf87 normal all mldsa65"
  echo "leaf65 normal all mldsa87"
  if limitable "$1"; then
    echo "leaf65 normal limited -"         # control of the limited configuration (mldsa65 and ecdsa_secp256r1_sha256)
    echo "leaf44 normal limited -"         # scheme mldsa44 NOT offered
  fi
  for d in normal sig_short sig_long sig_long16; do echo "leafec $d all -"; done
  echo "leafec normal all ecdsa_secp384r1_sha384"   # ECDSA control of the scheme case: a P-256 key under the P-384 scheme
  echo "leafec_null_sig normal all -"
  echo "leafec_ku normal all -"
}
limitable() { case $1 in openssl-*|boringssl|rustls|nss|gnutls) return 0;; *) return 1;; esac; }

gnutls_prio() {  # GnuTLS priority string: TLS 1.3, X25519, all or limited signature schemes
  if [ "$1" = limited ]; then
    echo "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-X25519:-SIGN-ALL:+SIGN-ML-DSA-65:+SIGN-ECDSA-SECP256R1-SHA256"
  else
    echo "NORMAL:-VERS-ALL:+VERS-TLS1.3:-GROUP-ALL:+GROUP-X25519:+SIGN-ML-DSA-44:+SIGN-ML-DSA-65:+SIGN-ML-DSA-87"
  fi
}

# ---------------- CLIENT side: the client <impl> against the tls13_mldsa_peer.py server ----------------
cli_argv() {  # cli_argv <impl> <port> <sigalgs> -> CMD, DIRT
  local impl=$1 P=$2 F=$3 sigs list
  sigs=$SIGALGS_ALL; [ "$F" = limited ] && sigs=$SIGALGS_LIMITED
  DIRT=$W; CMD=()
  case $impl in
    openssl-*) CMD=("$PURE/inst/$impl/bin/openssl" s_client -connect 127.0.0.1:$P -servername localhost -tls1_3 -groups X25519
                    -CAfile $C/roots.pem -verify_return_error -verify_hostname localhost -sigalgs "$sigs") ;;
    boringssl) CMD=("$PURE/inst/boringssl/bin/bssl" client -connect 127.0.0.1:$P -server-name localhost -min-version tls1.3
                    -curves X25519 -root-certs $C/roots.pem -sigalgs "$sigs") ;;
    gnutls) CMD=("$I/gnutls/bin/gnutls-cli" --x509cafile $C/roots.pem -p $P 127.0.0.1 --sni-hostname localhost
                 --verify-hostname localhost --priority "$(gnutls_prio "$F")") ;;
    go) CMD=("$I/go/bin/go_tls" -mode client -addr 127.0.0.1:$P -roots $C/roots.pem) ;;
    rustls) list=all; [ "$F" = limited ] && list=${SIGALGS_LIMITED//:/,}
            CMD=("$I/rustls/bin/rustls_tls" client 127.0.0.1:$P $C/roots.pem "$list") ;;
    nss) CMD=(env LD_LIBRARY_PATH=$NSSLIB "$NSSBIN/tstclnt" -h 127.0.0.1 -p $P -a localhost -V tls1.3:tls1.3 -I x25519
              -J "${sigs//:/,}" -d sql:$W/nssdb) ;;
    wolfssl*) DIRT=$W/src/$impl; CMD=("$I/$impl/bin/client" -h 127.0.0.1 -p $P -v 4 -A $C/roots.pem) ;;
  esac
}

NCASE=0
cli_case() {  # cli_case <impl> <cert> <defect> <sigalgs> <scheme> <repetition>
  local impl=$1 cert=$2 D=$3 F=$4 sch=$5 r=$6 P=$((6101 + NCASE % 50))
  local sl=$W/tmp/cli_srv_$1.out st=$W/tmp/cli_$1.strace co=$W/tmp/cli_$1.out sa=()
  NCASE=$((NCASE + 1))
  rm -f "$st" "$co"
  [ "$sch" != "-" ] && sa=(--scheme "$sch")
  $PY "$T" server --port $P --cert "$cert" "${sa[@]}" --defect "$D" --times 1 --timeout 8 --accept-wait 20 --dir "$C" > "$sl" 2>&1 &
  local ps=$!
  wait_ready "$sl" || { kill $ps 2>/dev/null; return; }
  echo "----- [client $impl] tls13_mldsa_peer server: cert $cert, scheme ${sch/-/of the key}, defect $D, client sigalgs $F (repetition $r)"
  cli_argv "$impl" $P "$F"
  ( cd "$DIRT" && printf 'GET / HTTP/1.0\r\n\r\n' | timeout 25 strace -f -qq -e trace=write,writev,sendto,sendmsg -xx -s 40 -o "$st" "${CMD[@]}" ) > "$co" 2>&1
  echo "  (the client exited with $?)"
  wait $ps
  grep -E 'RESULT|ALERT|signature_algorithms =|scheme we will use|CertificateVerify:|ERROR' "$sl" | cut -c1-300 | sed 's/^/  tls13_mldsa_peer server| /'
  # alert of the client: in plaintext (15 03 0x 00 02) or encrypted under its handshake key (17 03 03 00 13 = 2 B + type + 16 B)
  grep -E '\\x15\\x03\\x0[13]\\x00\\x02|\\x17\\x03\\x03\\x00\\x13' "$st" | cut -c1-200 | sed 's/^/  client strace| /'
  tr -d '\r' < "$co" | grep -v -E '^(-----|[A-Za-z0-9+/=]{40,}$)' | grep -v '^$' | grep -i -E 'error|fail|alert|verif|complet|handshake|refus|bad|invalid|illegal|decrypt|signature|certif|RESULT|CLIENT|SSL|GNUTLS|\*\*\*|return code' \
    | tail -n 6 | cut -c1-240 | sed 's/^/  client| /'
}

p_cli() {
  local impl=$1 line r
  {
    header "$impl"
    echo "# client side: the client under test receives the certificate and the CertificateVerify of tls13_mldsa_peer.py"
    while read -r line; do
      for r in $(seq "$REPS"); do cli_case "$impl" $line "$r"; done
    done < <(cases "$impl")
  } > "$L/cli_$impl${SUFFIX:-}.log" 2>&1
}

# ---------------- SERVER side: the server <impl> (requires a client certificate) against the tls13_mldsa_peer.py client ----------------
srv_argv() {  # srv_argv <impl> <port> <sigalgs> -> CMD, DIRT
  local impl=$1 P=$2 F=$3 sigs list
  sigs=$SIGALGS_ALL; [ "$F" = limited ] && sigs=$SIGALGS_LIMITED
  DIRT=$W; CMD=()
  case $impl in
    openssl-*) CMD=("$PURE/inst/$impl/bin/openssl" s_server -accept 127.0.0.1:$P -cert $C/leaf65.pem -key $C/leaf65.key.pem
                    -tls1_3 -groups X25519 -Verify 1 -CAfile $C/roots.pem -verify_return_error -www -naccept 1
                    -client_sigalgs "$sigs") ;;
    boringssl) CMD=("$W/bin/bssl_server" $P $C/leaf65.pem $C/leaf65.key.pem $C/roots.pem "$sigs") ;;
    gnutls) CMD=("$I/gnutls/bin/gnutls-serv" -p $P --x509certfile $C/leaf65.pem --x509keyfile $C/leaf65.key.pem
                 --x509cafile $C/roots.pem --require-client-cert --verify-client-cert --http --priority "$(gnutls_prio "$F")") ;;
    go) CMD=("$I/go/bin/go_tls" -mode server -addr 127.0.0.1:$P -cert $C/leaf65.pem -key $C/leaf65.key.pem -roots $C/roots.pem -require) ;;
    rustls) list=all; [ "$F" = limited ] && list=${SIGALGS_LIMITED//:/,}
            CMD=("$I/rustls/bin/rustls_tls" server 127.0.0.1:$P $C/leaf65.pem $C/leaf65.key.pem $C/roots.pem "$list") ;;
    nss) CMD=(env LD_LIBRARY_PATH=$NSSLIB "$NSSBIN/selfserv" -p $P -d sql:$W/nssdb_srv -n leaf65 -V tls1.3:tls1.3 -I x25519
              -J "${sigs//:/,}" -r -r) ;;
    wolfssl*) DIRT=$W/src/$impl; CMD=("$I/$impl/bin/server" -p $P -v 4 -c $C/leaf65.pem -k $C/leaf65.key.pem -A $C/roots.pem -g) ;;
  esac
}

srv_case() {  # srv_case <impl> <cert> <defect> <sigalgs> <scheme> <repetition>
  local impl=$1 cert=$2 D=$3 F=$4 sch=$5 r=$6 P=$((6201 + NCASE % 200)) sl=$W/tmp/srv_$1.out st=$W/tmp/srv_$1.strace sa=()
  NCASE=$((NCASE + 1))
  rm -f "$st" "$sl"
  [ "$sch" != "-" ] && sa=(--scheme "$sch")
  srv_argv "$impl" $P "$F"
  ( cd "$DIRT" && exec strace -f -qq -e trace=write,writev,sendto,sendmsg -xx -s 40 -o "$st" "${CMD[@]}" ) > "$sl" 2>&1 &
  local ps=$!
  if ! wait_listen $P; then echo "!! [$impl] the server is not listening on $P"; tail -5 "$sl"; kill $ps 2>/dev/null; wait $ps 2>/dev/null; return; fi
  echo "----- [server $impl] tls13_mldsa_peer client: cert $cert, scheme ${sch/-/of the key}, defect $D, server sigalgs $F (repetition $r)"
  timeout 40 $PY "$T" client --port $P --cert "$cert" "${sa[@]}" --defect "$D" --timeout 6 --dir "$C" 2>&1 \
    | grep -E 'RESULT|ALERT|CertificateRequest:|scheme of our|CertificateVerify:|did NOT ask|Traceback|Error' | cut -c1-300 | sed 's/^/  tls13_mldsa_peer client| /'
  sleep 0.3
  pkill -TERM -P $ps 2>/dev/null; kill $ps 2>/dev/null; wait $ps 2>/dev/null
  grep -E '\\x15\\x03\\x0[13]\\x00\\x02|\\x17\\x03\\x03\\x00\\x13' "$st" | cut -c1-200 | sed 's/^/  server strace| /'
  tr -d '\r' < "$sl" | grep -i -E 'error|alert|fail|handshake|illegal|bad|invalid|verif|signature|certif|SSL_accept|unexpected|decrypt|abort' \
    | grep -v -E '^(ACCEPT|-----)' | tail -n 5 | cut -c1-240 | sed 's/^/  server| /'
}

p_srv() {
  local impl=$1 line r
  {
    header "$impl"
    echo "# server side: the server under test requires a client certificate; it receives the certificate and the CertificateVerify of tls13_mldsa_peer.py"
    while read -r line; do
      for r in $(seq "$REPS"); do srv_case "$impl" $line "$r"; done
    done < <(cases "$impl")
  } > "$L/srv_$impl${SUFFIX:-}.log" 2>&1
}

p_prepare() {
  # NSS databases: nssdb (roots only, for tstclnt) and nssdb_srv (roots + leaf65 with its key, for selfserv).
  # Kept apart because NSS gives the same nickname to every certificate with the same subject (CN=localhost).
  local db n
  for db in nssdb nssdb_srv; do
    rm -rf "$W/$db"; mkdir -p "$W/$db"
    LD_LIBRARY_PATH=$NSSLIB "$NSSBIN/certutil" -N -d "sql:$W/$db" --empty-password
    for n in 44 65 87 ec; do
      LD_LIBRARY_PATH=$NSSLIB "$NSSBIN/certutil" -A -d "sql:$W/$db" -n root$n -t "CT,C,C" -i "$C/root$n.pem"
    done
  done
  LD_LIBRARY_PATH=$NSSLIB "$NSSBIN/pk12util" -i "$C/leaf65.p12" -d "sql:$W/nssdb_srv" -W "" || echo "!! pk12util leaf65"
  for db in nssdb nssdb_srv; do
    echo "--- $db"
    LD_LIBRARY_PATH=$NSSLIB "$NSSBIN/certutil" -L -d "sql:$W/$db"
    LD_LIBRARY_PATH=$NSSLIB "$NSSBIN/certutil" -K -d "sql:$W/$db" 2>&1 | tail -3
  done
}

p_smoke() {
  # Check of the script: tls13_mldsa_peer.py server against tls13_mldsa_peer.py client (the client verifies the
  # server signature with pyca)
  {
    header tls13_mldsa_peer
    local c d P=6401
    for c in leaf44 leaf65 leaf87 leafec; do
      for d in normal sig_short sig_long sig_long16 ctx hash; do
        [ "$c" = leafec ] && case $d in ctx|hash) continue ;; esac
        $PY "$T" server --port $P --cert $c --defect $d --times 1 --dir "$C" > "$W/tmp/smoke.out" 2>&1 &
        local ps=$!
        wait_ready "$W/tmp/smoke.out"
        echo "----- smoke $c $d"
        timeout 30 $PY "$T" client --port $P --cert leaf65 --verify-cv --dir "$C" 2>&1 | grep -E 'RESULT|smoke' | sed 's/^/  client| /'
        wait $ps
        grep -E 'RESULT|CertificateVerify:' "$W/tmp/smoke.out" | sed 's/^/  server| /'
        P=$((P + 1))
      done
    done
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
