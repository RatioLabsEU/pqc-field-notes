# Other-language part of the ML-DSA signing test. This file is sourced by run.sh (after HERE, WORK, W, fetch() are
# defined and Wycheproof is cloned into $WORK/wycheproof); it only defines LANG_ALL and one function lang_<argument>
# per argument, which run.sh calls in a subshell. Nothing runs when it is sourced.
#
#   go          Go standard library crypto/mldsa (Go 1.27.3) and CIRCL at commit 31be93db4772
#   java        Bouncy Castle bcprov-jdk18on 1.87 from Maven Central, lightweight API
#   jdk         OpenJDK's own ML-DSA (Eclipse Temurin, latest GA build of 24, 25, 26 and 27), modes def and int
#   rust        RustCrypto ml-dsa 0.1.2 (commit 8d3230a53453) and libcrux-ml-dsa 0.0.12 (commit 24330863b3d1),
#               libcrux with its automatic, portable and AVX2 paths
#   zig         Zig standard library 0.17.1, 0.16.0 and the current development build ("master"), ReleaseSafe and
#               ReleaseFast
#   npm         @noble/post-quantum 0.7.1, @theqrl/mldsa87 2.2.0 and noqtis 0.2.2, from npm
#   python      dilithium-py 1.5.1 and pqcrypto 1.0.0, from PyPI
#   nuget       BouncyCastle.Cryptography from nuget.org, 2.7.0 or the versions in BC_VERSIONS; Waher.Security.PQC,
#               1.2.0 and 1.3.0 or the versions in WAHER_VERSIONS
#   go-small    tink-go v2.9.0 and gmsm v0.45.4 (gmsm with its assembly and with -tags purego)
#   rust-small  cryptoxide 0.6.7, purecrypto 0.10.6 and macula-mldsa 0.3.0, from crates.io
#   swift       SwiftDilithium 3.6.0, with the Linux platform shim in swift/shim/
#   php         paragonie/pqcrypto_compat 0.3.4 from Packagist: its public interface and, separately, its Internal one
#   dart        pqcrypto 0.4.4 from pub.dev
#
# The vectors are converted to text by common/vectors_to_text.py (format described there). Each program writes one raw
# line per vector and common/classify.py compares it with the expected result; the output is the detail lines
# (vectors that do not pass, have no interface, or could only be verified) grouped by vector comment, followed by one
# total line per parameter set. When a library signs only with its own randomness, its signature cannot be compared
# byte for byte: classify.py checks that it verifies with the vector's public key, using dilithium-py 1.5.1.
#
# Needs, besides what run.sh needs: python3 with venv; for go and go-small, Go 1.27.3 (downloaded from go.dev into
# $WORK if the go on the PATH is another version); for java, a JDK (javac and java); for rust and rust-small, rustup and
# cargo (edition 2024); for npm, Node.js and npm; for nuget, the .NET 10 SDK; for php, PHP 8.1 or later and Composer.
# For zig, jdk, swift and dart the toolchains are downloaded: Zig from ziglang.org (sha256 checked against
# download/index.json), OpenJDK from api.adoptium.net, Swift 6.4.2 for Ubuntu 24.04 from download.swift.org (GPG
# signature checked with the swift.org keys) and the Dart SDK 3.14.1 (checked against its published .sha256sum).
# Everything is downloaded and built under $WORK/mldsa-signing/languages. Nothing is installed system-wide.
#
# Optional variables: JDK_VERSIONS (default "24 25 26 27"); JDK_MODES (def, int, comp, avx2; default "def int");
# ZIG_VERSIONS (default "0.17.1 0.16.0 master"); ZIG_MODES (default "ReleaseSafe ReleaseFast"); BC_VERSIONS (default
# "2.7.0").
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.

LANG_ALL="go java jdk rust zig npm python nuget go-small rust-small swift php dart"
LW="$W/languages"                       # work directory of this part
LV="$LW/vectors"; LO="$LW/out"; LB="$LW/bin"; LSRC="$LW/src"
L_PY="$LW/venv-ref/bin/python"          # Python with dilithium-py, used by vectors_to_text.py and classify.py
L_GO_VERSION=1.27.3

# Detail lines grouped without the tcId (and without the error message between <>), then the total line as it is.
l_summary() { grep '^  ' "$1" | sed 's/tcId=[0-9a-z]*//; s/<[^>]*>//' | sort | uniq -c | sort -rn | cut -c1-230; grep -v '^  ' "$1"; }
# l_classify <raw output> <parameter set> <name for the total line>
l_classify() { "$L_PY" -I "$HERE/common/classify.py" "$LV/sign_$2.txt" "$1" "$3" >"$1.cls" 2>&1; l_summary "$1.cls"; }

# Vectors: the Wycheproof clone made by run.sh, converted to text. dilithium-py (PyPI) derives the expanded keys from
# the seeds, for the libraries that only import an expanded key, and verifies the signatures made with randomness.
l_vectors() {
    local P WY="$WORK/wycheproof"
    if [ ! -x "$L_PY" ]; then
        { python3 -m venv "$LW/venv-ref" && "$LW/venv-ref/bin/pip" install -q --disable-pip-version-check dilithium-py==1.5.1; } \
            >"$LO/pip-ref.log" 2>&1 || { echo "## could not install dilithium-py (see $LO/pip-ref.log)"; return 1; }
    fi
    [ -s "$LV/sign_44.txt" ] && [ -s "$LV/sign_65.txt" ] && [ -s "$LV/sign_87.txt" ] && return 0
    echo "#### Wycheproof $(git -C "$WY" rev-parse --short=12 HEAD) ($(git -C "$WY" log -1 --format=%cs)); $("$L_PY" -I -c 'import importlib.metadata as m; print("dilithium-py", m.version("dilithium-py"))') as reference"
    for P in 44 65 87; do
        "$L_PY" -I "$HERE/common/vectors_to_text.py" "$WY/testvectors_v1" "$P" >"$LV/sign_$P.txt" || echo "vectors_to_text.py failed for $P"
        echo "   ML-DSA-$P: $(wc -l <"$LV/sign_$P.txt") vectors ($(grep -c '^s' "$LV/sign_$P.txt") with seed, $(grep -c '^n' "$LV/sign_$P.txt") with expanded key); sha256 of the JSON files: $(cat "$WY"/testvectors_v1/mldsa_${P}_sign_{seed,noseed}_test.json | sha256sum | cut -c1-16)"
    done
}

# l_start: work directories, a line about the machine, and the vectors.
l_start() {
    mkdir -p "$LV" "$LO" "$LB" "$LSRC"
    echo "#### $(date -u '+%d-%m-%Y %H:%M UTC'), $(uname -m), $(nproc) cores, CPU: $(grep -o -w 'avx2\|avx512f' /proc/cpuinfo | sort -u | tr '\n' ' ')"
    l_vectors
}

# Go 1.27.3: the go on the PATH if it is that release, the one ../major-libraries/run.sh downloads, or a download from
# go.dev into $LW. Sets L_GO and the Go environment (module and build caches under $LW).
l_go() {
    L_GO="$(command -v go || true)"
    if [ -z "$L_GO" ] || [ "$("$L_GO" env GOVERSION 2>/dev/null)" != "go$L_GO_VERSION" ]; then
        L_GO="$WORK/major-libraries/go$L_GO_VERSION/go/bin/go"
        [ -x "$L_GO" ] || L_GO="$LW/go$L_GO_VERSION/go/bin/go"
        if [ ! -x "$L_GO" ]; then
            mkdir -p "$LW/go$L_GO_VERSION" && curl -sSfL -o "$LW/go$L_GO_VERSION.linux-amd64.tar.gz" "https://go.dev/dl/go$L_GO_VERSION.linux-amd64.tar.gz" \
                && tar xzf "$LW/go$L_GO_VERSION.linux-amd64.tar.gz" -C "$LW/go$L_GO_VERSION" || { echo "## Go: could not download go$L_GO_VERSION"; return 1; }
            echo "   downloaded go$L_GO_VERSION.linux-amd64.tar.gz (sha256 $(sha256sum "$LW/go$L_GO_VERSION.linux-amd64.tar.gz" | cut -c1-64))"
        fi
    fi
    export GOTOOLCHAIN=local GOFLAGS="-mod=mod -modcacherw" GOPATH="$LW/gopath" GOMODCACHE="$LW/gopath/pkg/mod" GOCACHE="$LW/gocache"
}

# Rust: rustup's cargo and rustc, with the crate cache under $LW.
l_rust_env() {
    export CARGO_HOME="$LW/cargo-home" PATH="$HOME/.cargo/bin:$PATH" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
    command -v cargo >/dev/null && command -v rustc >/dev/null || { echo "## rustup and cargo are needed"; return 1; }
}

# ---------------------------------------------------------------------------------------------------------------------
# Go: crypto/mldsa of Go 1.27.3 and CIRCL at the commit in go/go.mod (proxy.golang.org, checksums in go.sum).
lang_go() {
    local prog mode P
    l_start || return 1
    l_go || return 1
    rm -rf "$LSRC/go"; cp -r "$HERE/go" "$LSRC/go"
    echo "#### $("$L_GO" version); CIRCL $(grep cloudflare/circl "$HERE/go/go.mod" | awk '{print $NF}')"
    ( cd "$LSRC/go" && "$L_GO" mod tidy && "$L_GO" build -o "$LB/go-std" ./std && "$L_GO" build -o "$LB/go-circl" ./circl ) >"$LO/go-build.log" 2>&1 \
        || { echo "## DOES NOT BUILD"; head -30 "$LO/go-build.log"; return 1; }
    grep -E '^github.com/cloudflare/circl .* h1' "$LSRC/go/go.sum" | sed 's/^/   go.sum: /'
    for prog in std circl; do
        for mode in msg mu; do
            echo "## $prog, mode $mode"
            for P in 44 65 87; do
                "$LB/go-$prog" "$LV/sign_$P.txt" "$P" "$mode" >"$LO/go-$prog-$mode-$P.out" 2>"$LO/go-$prog-$mode-$P.err"
                l_classify "$LO/go-$prog-$mode-$P.out" "$P" "Go $prog ML-DSA-$P ($mode)"
            done
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# Bouncy Castle (Java), lightweight API: the jar published on Maven Central, checked against its .sha1, run with the
# JDK on the PATH. The sources jar is downloaded next to it, to read the checks.
lang_java() {
    local D="$LW/bc" U=https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87 J=bcprov-jdk18on-1.87.jar f mode P
    l_start || return 1
    { command -v javac && command -v java; } >/dev/null || { echo "## java: javac and java are needed"; return 1; }
    mkdir -p "$D"
    for f in "$J" bcprov-jdk18on-1.87-sources.jar; do
        [ -f "$D/$f" ] || { curl -fsSL -o "$D/$f" "$U/$f" && curl -fsSL -o "$D/$f.sha1" "$U/$f.sha1"; }
    done
    echo "#### Bouncy Castle $J from Maven Central (sha256 $(sha256sum "$D/$J" | cut -c1-64); sha1 $([ "$(sha1sum "$D/$J" | cut -c1-40)" = "$(cut -c1-40 "$D/$J.sha1")" ] && echo matches || echo 'DOES NOT MATCH') the published .sha1); $(java -version 2>&1 | head -1)"
    rm -rf "$D/classes"; javac -cp "$D/$J" -d "$D/classes" "$HERE/java/SignBC.java" 2>"$LO/bc-javac.log" || { echo "## DOES NOT BUILD"; head "$LO/bc-javac.log"; return 1; }
    for mode in msg mu; do
        echo "## mode $mode"
        for P in 44 65 87; do
            java -cp "$D/$J:$D/classes" SignBC "$LV/sign_$P.txt" "$P" "$mode" >"$LO/bc-$mode-$P.out" 2>"$LO/bc-$mode-$P.err"
            l_classify "$LO/bc-$mode-$P.out" "$P" "Bouncy Castle 1.87 ML-DSA-$P ($mode)"
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# OpenJDK (Eclipse Temurin, the latest GA build of each feature release), its own ML-DSA through KeyFactory and
# Signature. JDK_MODES: def (40 rounds so that the just-in-time compiler kicks in), int (-Xint), comp (-Xcomp),
# avx2 (-XX:UseAVX=2).
lang_jdk() {
    local N J M OPT ROUNDS P
    l_start || return 1
    for N in ${JDK_VERSIONS:-24 25 26 27}; do
        J="$LW/jdks/jdk-$N"
        if [ ! -x "$J/bin/java" ]; then
            mkdir -p "$J" && curl -fsSL "https://api.adoptium.net/v3/binary/latest/$N/ga/linux/x64/jdk/hotspot/normal/eclipse" | tar xz -C "$J" --strip-components=1 \
                || { echo "== OpenJDK $N: could not download"; rm -rf "$J"; continue; }
        fi
        for M in ${JDK_MODES:-def int}; do
            case $M in
                def)  OPT="";             ROUNDS=40 ;;
                int)  OPT="-Xint";        ROUNDS=1 ;;
                comp) OPT="-Xcomp";       ROUNDS=2 ;;
                avx2) OPT="-XX:UseAVX=2"; ROUNDS=40 ;;
                *)    echo "unknown JDK mode: $M"; continue ;;
            esac
            echo "#### OpenJDK $("$J/bin/java" -version 2>&1 | head -1 | cut -d'"' -f2) ($(grep -m1 IMPLEMENTOR_VERSION "$J/release" | cut -d'"' -f2)), mode $M (${OPT:-no options}, rounds: $ROUNDS)"
            for P in 44 65 87; do
                "$J/bin/java" $OPT "$HERE/java/SignJDK.java" "$LV/sign_$P.txt" "$P" "$ROUNDS" >"$LO/jdk$N-$M-$P.out" 2>"$LO/jdk$N-$M-$P.err"
                [ "$P" = 44 ] && sed 's/^/   /' "$LO/jdk$N-$M-$P.err" | head -3
                l_classify "$LO/jdk$N-$M-$P.out" "$P" "OpenJDK $N ML-DSA-$P ($M)"
            done
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# RustCrypto ml-dsa and libcrux-ml-dsa at the commits in rust/Cargo.toml, built for this processor (target-cpu=native).
lang_rust() {
    local L mode P
    l_start || return 1
    l_rust_env || return 1
    rm -rf "$LSRC/rust"; cp -r "$HERE/rust" "$LSRC/rust"
    echo "#### $(rustc --version), RUSTFLAGS=\"-C target-cpu=native\""
    ( cd "$LSRC/rust" && RUSTFLAGS="-C target-cpu=native" CARGO_TARGET_DIR="$LW/target-rust" cargo build --release ) >"$LO/rust-build.log" 2>&1 \
        || { echo "## DOES NOT BUILD"; grep -E '^error' -A9 "$LO/rust-build.log" | head -40; return 1; }
    grep -E 'name = "(ml-dsa|libcrux-ml-dsa)"' -A2 "$LSRC/rust/Cargo.lock" | grep -E 'version|source' | sed 's/^/   /'
    for L in rustcrypto:msg rustcrypto:mu libcrux-auto:msg libcrux-portable:msg libcrux-avx2:msg; do
        mode="${L##*:}"; L="${L%%:*}"
        echo "## $L, mode $mode"
        for P in 44 65 87; do
            "$LW/target-rust/release/sign-rust" "$LV/sign_$P.txt" "$P" "$L" "$mode" >"$LO/rust-$L-$mode-$P.out" 2>"$LO/rust-$L-$mode-$P.err"
            l_classify "$LO/rust-$L-$mode-$P.out" "$P" "$L ML-DSA-$P ($mode)"
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# Zig standard library. l_get_zig downloads the versions given into $LW/zig/zig-<version>, checking the sha256 that
# ziglang.org/download/index.json publishes; "master" is the development build of the day.
l_get_zig() {
    local D="$LW/zig" VER URL SHA VERSION T
    mkdir -p "$D"
    curl -fsSL https://ziglang.org/download/index.json -o "$D/index.json" || { echo "could not download index.json"; return 1; }
    for VER in "$@"; do
        read -r URL SHA VERSION < <(python3 -I -c 'import json,sys
j=json.load(open(sys.argv[1]))[sys.argv[2]]; t=j["x86_64-linux"]
print(t["tarball"], t["shasum"], j.get("version", sys.argv[2]))' "$D/index.json" "$VER" 2>/dev/null)
        [ -n "${URL:-}" ] || { echo "== Zig $VER: not in index.json"; continue; }
        T="$D/$(basename "$URL")"
        [ -f "$T" ] || curl -fsSL "$URL" -o "$T" || { echo "== Zig $VER: could not download $URL"; continue; }
        if [ "$(sha256sum "$T" | cut -c1-64)" != "$SHA" ]; then echo "== Zig $VER: CHECKSUM DIFFERS, not used"; rm -f "$T"; continue; fi
        rm -rf "$D/zig-$VER"; mkdir -p "$D/zig-$VER" && tar xJf "$T" -C "$D/zig-$VER" --strip-components=1
        echo "== Zig $VER ($VERSION): $(basename "$URL"), sha256 $SHA checked"
    done
}

# The vectors are embedded at build time; the raw output is split by the "#set NN" markers.
lang_zig() {
    local VER Z D M P
    l_start || return 1
    l_get_zig ${ZIG_VERSIONS:-0.17.1 0.16.0 master}
    for VER in ${ZIG_VERSIONS:-0.17.1 0.16.0 master}; do
        Z="$LW/zig/zig-$VER/zig"; [ -x "$Z" ] || { echo "== Zig $VER: not downloaded"; continue; }
        D="$LW/zig/test-$VER"; rm -rf "$D"; mkdir -p "$D"; cp "$HERE/zig/sign.zig" "$LV"/sign_*.txt "$D/"
        for M in ${ZIG_MODES:-ReleaseSafe ReleaseFast}; do
            echo "#### Zig $("$Z" version), $M, cpu=native"
            if ( cd "$D" && "$Z" build-exe -O "$M" -mcpu=native sign.zig -femit-bin="p-$M" >"_b-$M.log" 2>&1 ); then
                ( cd "$D" && "./p-$M" 2>"_o-$M.log" )
                grep '^#end' "$D/_o-$M.log" | sed 's/^#end/   /'
                awk -v o="$LO/zig-$VER-$M" '/^#set/{f=o"-"$2".out"; next} /^#end/{next} {print > f}' "$D/_o-$M.log"
                for P in 44 65 87; do l_classify "$LO/zig-$VER-$M-$P.out" "$P" "Zig $VER ML-DSA-$P ($M)"; done
            else
                echo "## DOES NOT BUILD"; grep -m8 'error' "$D/_b-$M.log" | cut -c1-200
            fi
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# npm: versions pinned in npm/package.json, no install scripts; package-lock.json records the "integrity" checksum.
lang_npm() {
    local D="$LSRC/npm" X pkg sets modes M J
    l_start || return 1
    export npm_config_cache="$LW/npm-cache" npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
    mkdir -p "$D" && cp "$HERE/npm/package.json" "$HERE/npm/sign_npm.mjs" "$D/"
    echo "#### node $(node --version), npm $(npm --version)"
    ( cd "$D" && npm install --ignore-scripts --no-audit --no-fund ) >"$LO/npm-install.log" 2>&1 || { echo "## npm install failed"; tail -20 "$LO/npm-install.log"; return 1; }
    ( cd "$D" && node -e 'const l=require("./package-lock.json").packages; for (const [k,v] of Object.entries(l)) if (k) console.log("   npm", k.replace("node_modules/",""), v.version, v.integrity)' )
    for X in noble:44,65,87:msg,mu noqtis:44,65,87:msg,mu theqrl:87:msg; do
        pkg="${X%%:*}"; sets="$(echo "$X" | cut -d: -f2 | tr , ' ')"; modes="$(echo "$X" | cut -d: -f3 | tr , ' ')"
        for M in $modes; do
            echo "## $pkg, mode $M"
            for J in $sets; do
                ( cd "$D" && node sign_npm.mjs "$pkg" "$LV/sign_$J.txt" "$J" "$M" ) >"$LO/npm-$pkg-$M-$J.out" 2>"$LO/npm-$pkg-$M-$J.err"
                [ "$J" = "${sets%% *}" ] && [ "$M" = msg ] && sed 's/^/   /' "$LO/npm-$pkg-$M-$J.err" | head -3
                l_classify "$LO/npm-$pkg-$M-$J.out" "$J" "$pkg ML-DSA-$J ($M)"
            done
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# PyPI: one virtual environment per package, only the prebuilt wheel pip chooses; the wheel and a checksum are printed.
lang_python() {
    local n spec M J
    l_start || return 1
    export PIP_CACHE_DIR="$LW/pip-cache"
    for n in dilithium:dilithium-py==1.5.1 pqcrypto:pqcrypto==1.0.0; do
        spec="${n#*:}"; n="${n%%:*}"
        [ -x "$LW/venv-$n/bin/python" ] || { python3 -m venv "$LW/venv-$n" && "$LW/venv-$n/bin/pip" install -q --only-binary=:all: "$spec"; } >"$LO/pip-$n.log" 2>&1
        "$LW/venv-$n/bin/python" -I -c 'import sys,hashlib,importlib.metadata as m
d=m.distribution(sys.argv[1]); w=d.read_text("WHEEL").split("Tag: ")[1].split()[0]
f=[p for p in d.files if str(p).endswith((".so","/ml_dsa.py"))][0]
h=hashlib.sha256(f.locate().read_bytes()).hexdigest()
print(f"#### {d.name} {d.version} (wheel {w}, Python {sys.version.split()[0]}, from PyPI); sha256 of {f}: {h}")' "${spec%%==*}"
        for M in msg mu; do
            [ "$n" = pqcrypto ] && [ "$M" = mu ] && continue      # pqcrypto has no external mu
            echo "## $n, mode $M"
            for J in 44 65 87; do      # the three sets at once: dilithium-py is pure Python and slow
                "$LW/venv-$n/bin/python" -I "$HERE/python/sign_py.py" "$n" "$LV/sign_$J.txt" "$J" "$M" >"$LO/py-$n-$M-$J.out" 2>"$LO/py-$n-$M-$J.err" &
            done; wait
            for J in 44 65 87; do l_classify "$LO/py-$n-$M-$J.out" "$J" "$n ML-DSA-$J ($M)"; done
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# NuGet: BouncyCastle.Cryptography (versions in BC_VERSIONS) and Waher.Security.PQC (versions in WAHER_VERSIONS; default
# 1.2.0 and 1.3.0), built for net10.0.
lang_nuget() {
    local VER D J M f
    l_start || return 1
    export NUGET_PACKAGES="$LW/nuget" DOTNET_CLI_HOME="$LW/dotnet-home" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
    echo "#### dotnet $(dotnet --version), runtime $(dotnet --list-runtimes | grep -o 'NETCore.App 10[^ ]*' | head -1)"
    for VER in ${BC_VERSIONS:-2.7.0}; do
        D="$LSRC/nuget-$VER"; rm -rf "$D"; mkdir -p "$D" && cp "$HERE/nuget/Program.cs" "$HERE/nuget/SignNuget.csproj" "$D/"
        ( cd "$D" && dotnet build -c Release -nologo -v q -p:BCVersion="$VER" -o "$D/bin" ) >"$LO/nuget-build-$VER.log" 2>&1 \
            || { echo "## DOES NOT BUILD with BC $VER"; grep -E 'error' "$LO/nuget-build-$VER.log" | sort -u | head -20; continue; }
        for f in "$NUGET_PACKAGES"/bouncycastle.cryptography/"$VER"/*.nupkg.sha512; do echo "   nuget.org bouncycastle.cryptography/$VER sha512(base64)=$(cat "$f")"; done
        echo "## bc, mode msg"
        for J in 44 65 87; do
            dotnet "$D/bin/SignNuget.dll" "$LV/sign_$J.txt" "$J" >"$LO/nuget-bc-$VER-$J.out" 2>"$LO/nuget-bc-$VER-$J.err"
            [ "$J" = 44 ] && sed 's/^/   /' "$LO/nuget-bc-$VER-$J.err" | head -3
            l_classify "$LO/nuget-bc-$VER-$J.out" "$J" "bc $VER ML-DSA-$J (msg)"
        done
    done
    for VER in ${WAHER_VERSIONS:-1.2.0 1.3.0}; do
        D="$LSRC/nuget-waher-$VER"; rm -rf "$D"; mkdir -p "$D" && cp "$HERE/nuget/Program.cs" "$HERE/nuget/SignNuget.csproj" "$D/"
        ( cd "$D" && dotnet build -c Release -nologo -v q -p:WaherVersion="$VER" -o "$D/bin" ) >"$LO/nuget-build-waher-$VER.log" 2>&1 \
            || { echo "## DOES NOT BUILD with Waher.Security.PQC $VER"; grep -E 'error' "$LO/nuget-build-waher-$VER.log" | sort -u | head -20; continue; }
        for f in "$NUGET_PACKAGES"/waher.security.pqc/"$VER"/*.nupkg.sha512; do echo "   nuget.org waher.security.pqc/$VER sha512(base64)=$(cat "$f")"; done
        for M in msg mu; do
            echo "## waher, mode $M"
            for J in 44 65 87; do
                dotnet "$D/bin/SignNuget.dll" "$LV/sign_$J.txt" "$J" waher "$M" >"$LO/nuget-waher-$VER-$M-$J.out" 2>"$LO/nuget-waher-$VER-$M-$J.err"
                [ "$J" = 44 ] && [ "$M" = msg ] && sed 's/^/   /' "$LO/nuget-waher-$VER-$M-$J.err" | head -3
                l_classify "$LO/nuget-waher-$VER-$M-$J.out" "$J" "waher $VER ML-DSA-$J ($M)"
            done
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# Go: tink-go v2.9.0 and gmsm v0.45.4 from proxy.golang.org (go.sum pins the checksums); gmsm with its assembly and
# with -tags purego.
lang_go_small() {
    local prog P
    l_start || return 1
    l_go || return 1
    rm -rf "$LSRC/go-small"; cp -r "$HERE/go-small" "$LSRC/go-small"
    echo "#### $("$L_GO" version)"
    ( cd "$LSRC/go-small" && "$L_GO" mod tidy && "$L_GO" build -o "$LB/tink" ./tink && "$L_GO" build -o "$LB/gmsm-asm" ./gmsm \
        && "$L_GO" build -tags purego -o "$LB/gmsm-purego" ./gmsm ) >"$LO/go-small-build.log" 2>&1 \
        || { echo "## DOES NOT BUILD"; head -30 "$LO/go-small-build.log"; return 1; }
    grep -E '^github.com/(emmansun/gmsm|tink-crypto/tink-go/v2) v[^ ]* h1' "$LSRC/go-small/go.sum" | sed 's/^/   go.sum: /'
    for prog in tink gmsm-asm gmsm-purego; do
        echo "## $prog"
        for P in 44 65 87; do
            "$LB/$prog" "$LV/sign_$P.txt" "$P" >"$LO/$prog-$P.out" 2>"$LO/$prog-$P.err"
            l_classify "$LO/$prog-$P.out" "$P" "$prog ML-DSA-$P"
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# Rust: cryptoxide, purecrypto and macula-mldsa from crates.io (Cargo.lock records the checksum of each .crate).
lang_rust_small() {
    local L mode P
    l_start || return 1
    l_rust_env || return 1
    rm -rf "$LSRC/rust-small"; cp -r "$HERE/rust-small" "$LSRC/rust-small"
    echo "#### $(rustc --version)"
    ( cd "$LSRC/rust-small" && CARGO_TARGET_DIR="$LW/target-rust-small" cargo build --release ) >"$LO/rust-small-build.log" 2>&1 \
        || { echo "## DOES NOT BUILD"; grep -E '^error' -A9 "$LO/rust-small-build.log" | head -50; return 1; }
    awk '/^name = "(cryptoxide|purecrypto|macula-mldsa)"/{n=$3; getline v; getline s; getline c; print "   crates.io", n, v, c}' "$LSRC/rust-small/Cargo.lock"
    for L in cryptoxide:msg purecrypto:msg macula:msg macula-internal:msg macula-internal:mu; do
        mode="${L##*:}"; L="${L%%:*}"
        echo "## $L, mode $mode"
        for P in 44 65 87; do
            "$LW/target-rust-small/release/sign-rust-small" "$LV/sign_$P.txt" "$P" "$L" "$mode" >"$LO/$L-$mode-$P.out" 2>"$LO/$L-$mode-$P.err"
            l_classify "$LO/$L-$mode-$P.out" "$P" "$L ML-DSA-$P ($mode)"
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# Swift: the official swift.org toolchain for Ubuntu 24.04, checked with its GPG signature and the swift.org keys (in a
# gpg home directory of its own; the key file is served compressed, hence --compressed). SwiftDilithium and BigInt call
# SecRandomCopyBytes (Apple's Security.framework): they are put in edit mode (swift package edit, at the revision pinned
# by Package.resolved) and swift/shim/SecRandomLinux.swift, which only provides system randomness, is added to each.
# HOME points into $LW for the SwiftPM and clang caches.
l_get_swift() {
    local U=https://download.swift.org/swift-6.4.2-release/ubuntu2404/swift-6.4.2-RELEASE/swift-6.4.2-RELEASE-ubuntu24.04.tar.gz
    local F="$LW/downloads/$(basename "$U")"
    mkdir -p -m 700 "$LW/gnupg"; mkdir -p "$LW/downloads" "$LW/swift"
    { [ -s "$F" ] || curl -sSfL "$U" -o "$F"; } && curl -sSfL "$U.sig" -o "$F.sig" \
        && curl -sSfL --compressed https://www.swift.org/keys/all-keys.asc -o "$LW/downloads/swift-keys.asc" \
        && gpg --homedir "$LW/gnupg" --batch --quiet --import "$LW/downloads/swift-keys.asc" \
        && gpg --homedir "$LW/gnupg" --batch --verify "$F.sig" "$F" \
        && tar xzf "$F" -C "$LW/swift" --strip-components=1
}
lang_swift() {
    local SW="$LW/swift/usr/bin/swift" D="$LSRC/swift" dep P T
    l_start || return 1
    [ -x "$SW" ] || l_get_swift >"$LO/swift-download.log" 2>&1 || { echo "## Swift: could not download the toolchain"; tail -5 "$LO/swift-download.log"; return 1; }
    mkdir -p "$D" && cp -r "$HERE/swift/." "$D/"
    export HOME="$LW/swift-home"; mkdir -p "$HOME"
    echo "#### $("$SW" --version 2>&1 | head -1)"
    T=$(ls "$LW"/downloads/swift-*.tar.gz 2>/dev/null | head -1)
    echo "   signature of $(basename "$T"): $(gpg --homedir "$LW/gnupg" --batch --verify "$T.sig" "$T" 2>&1 | grep -E 'Good|BAD' | head -1)"
    ( cd "$D" && "$SW" package resolve ) >"$LO/swift-resolve.log" 2>&1 || { echo "## swift package resolve failed"; tail -20 "$LO/swift-resolve.log"; return 1; }
    for dep in BigInt SwiftDilithium; do
        [ -d "$D/Packages/$dep" ] || ( cd "$D" && "$SW" package edit "$dep" ) >>"$LO/swift-resolve.log" 2>&1
        cp "$D/shim/SecRandomLinux.swift" "$D/Packages/$dep/Sources/$dep/SecRandomLinux.swift"
        echo "   $dep: $(git -C "$D/Packages/$dep" describe --tags --always 2>/dev/null) $(git -C "$D/Packages/$dep" rev-parse HEAD 2>/dev/null)," \
             "changes: $(git -C "$D/Packages/$dep" status --porcelain | tr '\n' ' ')"
    done
    python3 -I -c 'import json,sys
for p in json.load(open(sys.argv[1]))["pins"]: print("   Package.resolved:", p["identity"], p["state"].get("version"), p["state"].get("revision"))' "$D/Package.resolved"
    ( cd "$D" && "$SW" build -c release ) >"$LO/swift-build.log" 2>&1 \
        || { echo "## DOES NOT BUILD"; grep -E 'error:' "$LO/swift-build.log" | sort -u | head -20; return 1; }
    for P in 44 65 87; do
        "$D/.build/release/sign-dilithium" "$LV/sign_$P.txt" "$P" >"$LO/swift-$P.out" 2>"$LO/swift-$P.err"
        l_classify "$LO/swift-$P.out" "$P" "SwiftDilithium 3.6.0 ML-DSA-$P"
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# PHP: the system php and composer; paragonie/pqcrypto_compat 0.3.4 from Packagist (composer.lock records the commit
# and the archive checksum). No scripts or plugins. Mode "public" (Compat, random rnd) and mode "internal" (the
# package's Internal namespace, with a chosen rnd) to compare byte for byte.
lang_php() {
    local D="$LSRC/php" P M
    l_start || return 1
    export COMPOSER_HOME="$LW/composer-home" COMPOSER_CACHE_DIR="$LW/composer-cache" XDEBUG_MODE=off
    mkdir -p "$D" && cp "$HERE/php/composer.json" "$HERE/php/sign.php" "$D/"
    echo "#### $(php --version | head -1), $(composer --version 2>/dev/null | head -1)"
    ( cd "$D" && composer install --no-interaction --no-scripts --no-plugins --no-progress ) >"$LO/php-composer.log" 2>&1 \
        || { echo "## composer install failed"; tail -20 "$LO/php-composer.log"; return 1; }
    ( cd "$D" && php -r '$l=json_decode(file_get_contents("composer.lock"),true); foreach($l["packages"] as $p) echo "   packagist ", $p["name"], " ", $p["version"], " commit ", $p["source"]["reference"] ?? "?", " dist sha ", $p["dist"]["shasum"] ?: "(empty)", "\n";' )
    echo "   pqcrypto extension loaded: $(php -r 'echo extension_loaded("pqcrypto") ? "yes" : "no";')"
    for M in public internal; do
        echo "## mode $M"
        for P in 44 65 87; do      # pure PHP is slow: one parameter set at a time
            ( cd "$D" && php -d memory_limit=1G sign.php "$LV/sign_$P.txt" "$P" "$M" ) >"$LO/php-$M-$P.out" 2>"$LO/php-$M-$P.err"
            l_classify "$LO/php-$M-$P.out" "$P" "pqcrypto_compat 0.3.4 ML-DSA-$P ($M)"
        done
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# Dart: the official stable SDK (storage.googleapis.com/dart-archive), checked against its .sha256sum; pqcrypto 0.4.4
# from pub.dev (pubspec.lock records the sha256 of the archive). Compiled to a native executable.
l_get_dart() {
    local U=https://storage.googleapis.com/dart-archive/channels/stable/release/3.14.1/sdk/dartsdk-linux-x64-release.zip
    mkdir -p "$LW/downloads" && ( cd "$LW/downloads" && curl -sSfLO "$U" && curl -sSfLO "$U.sha256sum" \
        && sha256sum -c dartsdk-linux-x64-release.zip.sha256sum ) && unzip -q -o "$LW/downloads/dartsdk-linux-x64-release.zip" -d "$LW"
}
lang_dart() {
    local DT="$LW/dart-sdk/bin/dart" D="$LSRC/dart" P
    l_start || return 1
    export PUB_CACHE="$LW/pub-cache" DART_DISABLE_ANALYTICS=1
    [ -x "$DT" ] || l_get_dart >"$LO/dart-download.log" 2>&1 || { echo "## Dart: could not download the SDK"; tail -5 "$LO/dart-download.log"; return 1; }
    mkdir -p "$D" && cp -r "$HERE/dart/." "$D/"
    echo "#### $("$DT" --version 2>&1); published sha256 of the SDK: $(cut -c1-64 "$LW/downloads/dartsdk-linux-x64-release.zip.sha256sum" 2>/dev/null)"
    ( cd "$D" && "$DT" pub get ) >"$LO/dart-pub.log" 2>&1 || { echo "## dart pub get failed"; tail -20 "$LO/dart-pub.log"; return 1; }
    awk '/^  pqcrypto:/{n=1} n && /sha256:/{print "   pub.dev pqcrypto sha256", $2} n && /version:/{print "     ", $0; n=0}' "$D/pubspec.lock"
    ( cd "$D" && "$DT" compile exe bin/sign.dart -o "$LB/sign-dart" ) >"$LO/dart-build.log" 2>&1 || { echo "## DOES NOT BUILD"; tail -20 "$LO/dart-build.log"; return 1; }
    for P in 44 65 87; do
        "$LB/sign-dart" "$LV/sign_$P.txt" "$P" >"$LO/dart-$P.out" 2>"$LO/dart-$P.err"
        l_classify "$LO/dart-$P.out" "$P" "pqcrypto (Dart) 0.4.4 ML-DSA-$P"
    done
}
