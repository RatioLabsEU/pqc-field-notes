# Hybrid key exchange tests · common environment. Source it with: . ./common.sh
# Everything lives in $WORK (default /tmp/tls13-hybrid). Nothing is written to ~: the Go, Cargo and pip caches and
# the temporary files are redirected here.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.

WORK=${WORK:-/tmp/tls13-hybrid}
export WORK
export SRC=$WORK/src          # clones (--depth 1)
export INST=$WORK/inst        # installations (prefixes)
export CERTS=$WORK/certs      # self-signed certificates
export LOGS=$WORK/logs        # logs of each run
export TMPDIR=$WORK/tmp
export GOCACHE=$WORK/go/cache GOMODCACHE=$WORK/go/mod GOPATH=$WORK/go/path GOTOOLCHAIN=local GOFLAGS=-modcacherw
export CARGO_HOME=$WORK/cargo CARGO_TARGET_DIR=$WORK/cargo-target
export PIP_CACHE_DIR=$WORK/pipcache XDG_CACHE_HOME=$WORK/cache
export PATH=$HOME/.cargo/bin:$WORK/venv/bin:$PATH
mkdir -p "$SRC" "$INST" "$CERTS" "$LOGS" "$TMPDIR" "$GOCACHE" "$GOMODCACHE" "$GOPATH" "$CARGO_HOME" "$XDG_CACHE_HOME"

# Fixed ports, all on 127.0.0.1
declare -A PORT=(
  [openssl-3.5]=4431 [openssl-master]=4432 [boringssl]=4433 [wolfssl]=4434
  [gnutls]=4435 [go]=4436 [rustls]=4437 [nss]=4438 [botan]=4439
)

clone_repo() {  # clone_repo <url> <dir> [branch|tag]
  local url=$1 dir=$2 ref=${3:-}
  if [ -d "$SRC/$dir/.git" ]; then return 0; fi
  if [ -n "$ref" ]; then
    git clone -q --depth 1 --branch "$ref" "$url" "$SRC/$dir"
  else
    git clone -q --depth 1 "$url" "$SRC/$dir"
  fi
}

commit_of() {  # commit_of <dir> -> "hash date"
  git -C "$SRC/$1" log -1 --format='%H %ci'
}

# Wait until a TCP port on 127.0.0.1 accepts connections
wait_port() {
  local p=$1 n=0
  while ! (exec 3<>/dev/tcp/127.0.0.1/$p) 2>/dev/null; do
    n=$((n+1)); [ $n -gt 100 ] && return 1; sleep 0.2
  done
  return 0
}
