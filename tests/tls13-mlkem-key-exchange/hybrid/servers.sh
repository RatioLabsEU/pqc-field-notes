# Hybrid key exchange tests · how each server is started. Sourced by run.sh and clients.sh (inside `unshare -rn`, a
# network namespace of its own in which only the lo interface exists: nothing leaves the machine and nothing from
# outside can reach the servers).
#
# start_server <impl> [group]  -> starts it in the background and leaves its pid in $SERVER_PID
# HYBRID_GROUPS[<impl>]        -> hybrid groups enabled in that server (tlslite names)
# TLS12[<impl>]=1              -> the server also accepts TLS 1.2 (for test-no-mlkem-in-old-tls)
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.

C=$CERTS
ALL_GROUPS="X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024"

start_server() {
  local impl=$1 p=${PORT[$1]} g=${2:-}
  local log="$LOGS/server_$impl${g:+_$g}.stderr"
  case $impl in
    openssl-3.5|openssl-master)
      "$INST/$impl/bin/openssl" s_server -accept 127.0.0.1:$p -cert $C/rsa.crt -key $C/rsa.key \
        -groups X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024:X25519:secp256r1:secp384r1 -www -quiet \
        > "$log" 2>&1 &
      ;;
    boringssl)
      # bssl has X25519MLKEM768 as its only hybrid (and pure MLKEM1024)
      "$INST/boringssl/bin/bssl" server -accept $p -cert $C/rsa.crt -key $C/rsa.key \
        -curves X25519MLKEM768:X25519:P-256:P-384 -loop -www > "$log" 2>&1 &
      ;;
    wolfssl)
      # the wolfSSL example runs from its source tree (it looks for ./certs); -i loop, -x do not close on errors
      ( cd "$SRC/wolfssl" && exec "$INST/wolfssl/bin/server" -p $p -v ${WOLF_V:-d} -c $C/rsa.crt -k $C/rsa.key \
          -d -i -x -g ${g:+--pqc $g} ) > "$log" 2>&1 &
      ;;
    go)
      "$INST/go/bin/go_tls" -mode server -addr 127.0.0.1:$p -cert $C/rsa.crt -key $C/rsa.key \
        -groups X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024,X25519,P256,P384 > "$log" 2>&1 &
      ;;
    rustls)
      "$INST/rustls/bin/rustls_tls" server 127.0.0.1:$p $C/rsa.crt $C/rsa.pk8.pem \
        X25519MLKEM768,SecP256r1MLKEM768,X25519,P256,P384 > "$log" 2>&1 &
      ;;
    nss)
      LD_LIBRARY_PATH="$INST/nss/dist/lib" "$INST/nss/dist/bin/selfserv" -p $p -d "sql:$WORK/nssdb" -n server \
        -V tls1.2:tls1.3 -I x25519mlkem768,secp256r1mlkem768,secp384r1mlkem1024,x25519,P256,P384 > "$log" 2>&1 &
      ;;
    botan)
      "$INST/botan/bin/botan" tls_server $C/rsa.crt $C/rsa.pk8.pem --port=$p --policy="$WORK/botan_policy.txt" \
        > "$log" 2>&1 &
      ;;
    gnutls)
      LD_LIBRARY_PATH="$INST/gnutls/lib:$INST/leancrypto/lib:$INST/nettle/lib" "$INST/gnutls/bin/gnutls-serv" \
        --http -a -p $p --x509certfile=$C/rsa.crt --x509keyfile=$C/rsa.key \
        --priority="NORMAL:+GROUP-X25519-MLKEM768:+GROUP-SECP256R1-MLKEM768:+GROUP-SECP384R1-MLKEM1024" > "$log" 2>&1 &
      ;;
    *) echo "unknown implementation $impl"; return 1 ;;
  esac
  SERVER_PID=$!
  wait_port $p || { echo "server $impl did not open port $p"; cat "$log"; return 1; }
}

stop_server() { kill $SERVER_PID 2>/dev/null; wait $SERVER_PID 2>/dev/null; sleep 0.3; }

# test-tls13-mlkem.py options per server: those that send "cookie" in the HelloRetryRequest need --cookie (without it
# tlsfuzzer does not echo it and the server answers missing_extension, rightly)
declare -A MLKEM_FLAGS=( [nss]="--cookie" )

# Groups each CLIENT offers (clients.sh); if missing, the same as the server
declare -A CLIENT_GROUPS=( [boringssl]=X25519MLKEM768 [rustls]=X25519MLKEM768,SecP256r1MLKEM768 )

# Servers that accept TLS 1.2 (test-no-mlkem-in-old-tls.py) and options for that script
declare -A TLS12=( [openssl-3.5]=1 [openssl-master]=1 [boringssl]=1 [wolfssl]=1 [go]=1 [rustls]=1
                   [nss]=1 [botan]=1 [gnutls]=1 )
declare -A OLDTLS_FLAGS
for _i in "${!TLS12[@]}"; do OLDTLS_FLAGS[$_i]="-C TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 -M"; done

# Hybrid groups enabled in each server (confirmed by the control case)
declare -A HYBRID_GROUPS=(
  [openssl-3.5]=$ALL_GROUPS [openssl-master]=$ALL_GROUPS [boringssl]=X25519MLKEM768
  [wolfssl]=$ALL_GROUPS [go]=$ALL_GROUPS [rustls]=X25519MLKEM768,SecP256r1MLKEM768
  [nss]=$ALL_GROUPS [botan]=$ALL_GROUPS [gnutls]=$ALL_GROUPS
)
