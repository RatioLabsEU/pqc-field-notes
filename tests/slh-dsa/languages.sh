# SLH-DSA (FIPS 205) outside C: the NIST ACVP vectors (keyGen, sigGen, sigVer; usnistgov/ACVP-Server at
# a7f283cdc87d, gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json; the SLH-DSA files
# are the same as at the commit used by the C part) and 11 edge cases of our own per parameter set (common/
# acvp_to_text.py; they are ours, not NIST's), against implementations in Rust, Java, Go, JavaScript, Python, C#, Dart
# and Swift, through their public interface.
#
# This file is sourced by run.sh, which defines HERE, WORK, W and fetch(). It only defines LANG_ALL and one function
# per argument (lang_<argument with - replaced by _>); run.sh calls each one in a subshell.
#
#   rust-slh01       RustCrypto slh-dsa 0.1.0 (crates.io)            rust/   (all four Rust libraries in one crate)
#   rust-slh02       RustCrypto slh-dsa 0.2.0-rc.5 (crates.io)
#   rust-fips205     fips205 0.5.0 (integritychain, crates.io)
#   rust-purecrypto  purecrypto 0.10.6 (KarpelesLab, crates.io)
#   java-bc          Bouncy Castle bcprov-jdk18on 1.87 (Maven Central), lightweight API      java/
#   go-circl         CIRCL v1.6.5, sign/slhdsa                         go/   (one module, one program per library)
#   go-gmsm          gmsm v0.45.4, slhdsa
#   go-trailofbits   go-slh-dsa v0.1.0 (Trail of Bits)
#   go-cross         cross-check of the empty message (own case): CIRCL signs, gmsm verifies; and SLHSign of
#                    go-slh-dsa with rand = nil
#   js-noble         @noble/post-quantum 0.7.1 (npm)                   js/
#   python-slhdsa    SLH-DSA 0.2.5 (PyPI)                              python/
#   python-pqcrypto  pqcrypto 1.0.0 (PyPI, backbone-hq)
#   csharp-bc        BouncyCastle.Cryptography 2.7.0 (nuget.org)       csharp/
#   dart-pqcrypto    pqcrypto 0.4.4 (pub.dev)                          dart/
#   swift-sphincs    SwiftSPHINCS 3.5.0 (Swift package), with the Linux platform patch swift/shim/
#
# Parts, chosen with the environment variable PARTS (space-separated; the full output of each program is kept in
# $W/languages/out/<library>-<part>.out):
#   verify          sigVer, the 12 parameter sets
#   keygen          keyGen, the 12 parameter sets
#   own             our own edge cases, the 12 parameter sets (P0..P10, see common/acvp_to_text.py)
#   sign-f          sigGen, the six "f" sets
#   sign-s          sigGen, the six "s" sets (slow: signing with the "s" sets is the costly part)
#   sign-s-sample   sigGen with the "s" sets, first vector of each group (deterministic / randomized x external pure /
#                   external pre-hash / internal): 6 vectors per set
#   sign-s-mini     sigGen with the "s" sets, one vector per set (the first deterministic external pure one)
#   own-f           own cases with the "f" sets only
#   own-s-verify    own cases with the "s" sets, only those that do not sign successfully (P0, P2, P3, P7 to P10)
#   internal        only the groups of the internal interface, sigVer and sigGen (java-bc, through the protected
#                   methods)
# Without PARTS each library runs the parts of our run (results/<library>.log):
#   rust-*, go-circl, go-gmsm, go-trailofbits, python-pqcrypto, csharp-bc:  verify keygen own sign-f sign-s
#   java-bc:                       verify keygen own sign-f internal sign-s
#   go-cross:                      own
#   js-noble, python-slhdsa, swift-sphincs:  verify keygen own sign-f sign-s-sample
#   dart-pqcrypto:                 verify keygen sign-f own-f own-s-verify sign-s-mini
#
# Needs: git, curl, python3 with venv, gpg, unzip; and for each library: rustup and cargo (rust-*), a JDK (java-bc),
# Go 1.27 (go-*), Node.js and npm (js-noble), the .NET 10 SDK (csharp-bc). The Dart SDK 3.14.1 and the Swift 6.4.2
# toolchain for Ubuntu 24.04 are downloaded and checked (sha256 / GPG signature). Sources are copied to
# $W/languages/src and everything is downloaded and built under $W/languages. Nothing is installed system-wide.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.

LANG_ALL="rust-slh01 rust-slh02 rust-fips205 rust-purecrypto java-bc go-circl go-gmsm go-trailofbits go-cross js-noble python-slhdsa python-pqcrypto csharp-bc dart-pqcrypto swift-sphincs"
L_ACVP_COMMIT=a7f283cdc87d2d6dd93c1bac59e5622c5f9f8324   # usnistgov/ACVP-Server (the SLH-DSA files last changed in 112690e8484d)

# Work directories and caches, all under $W/languages. Called at the start of each lang_ function (subshell).
l_init() {
    LW="$W/languages"; LV="$LW/vectors"; LS="$LW/out"; LB="$LW/bin"; LSRC="$LW/src"
    mkdir -p "$LV" "$LS" "$LB" "$LSRC"
    export CARGO_HOME="$LW/cargo-home" CARGO_TARGET_DIR="$LW/target" RUSTUP_HOME="${RUSTUP_HOME:-$HOME/.rustup}"
    export PATH="$HOME/.cargo/bin:$PATH"
    export GOPATH="$LW/gopath" GOCACHE="$LW/gocache" GOMODCACHE="$LW/gomodcache" GOFLAGS=-modcacherw GOTOOLCHAIN=local
    export npm_config_cache="$LW/npm-cache" npm_config_update_notifier=false npm_config_fund=false npm_config_audit=false
    export NUGET_PACKAGES="$LW/nuget" DOTNET_CLI_HOME="$LW/dotnet-home" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
    export PUB_CACHE="$LW/pub-cache" DART_DISABLE_ANALYTICS=1
    export PIP_CACHE_DIR="$LW/pip-cache"
    echo "#### $(date -u '+%d-%m-%Y %H:%M UTC'), $(uname -m), $(nproc) cores, load: $(cut -d' ' -f1-3 /proc/loadavg)"
}

# Copies one language directory of this folder to $LSRC (sources are overwritten; build products are kept).
l_src() { mkdir -p "$LSRC/$1" && cp -r "$HERE/$1/." "$LSRC/$1/"; }

# Summary: the total lines as they are, fingerprints apart, and the detail lines grouped (without the tcId) with the
# number of times each one appears.
l_summary() {
    grep -v '^  \|^# fingerprints' "$1"
    grep '^  ' "$1" | sed 's/tcId=[0-9P]*//' | sort | uniq -c | sort -rn | cut -c1-230 || true
}

# Vectors: the ACVP JSON files at the pinned commit (downloaded once) converted to text by common/acvp_to_text.py.
l_vectors() {
    local d f
    [ -f "$LV/.done" ] && return 0
    for d in keyGen sigGen sigVer; do
        mkdir -p "$LW/acvp/$d"
        for f in internalProjection.json registration.json; do
            [ -s "$LW/acvp/$d/$f" ] || curl -sSfL -o "$LW/acvp/$d/$f" \
                "https://raw.githubusercontent.com/usnistgov/ACVP-Server/$L_ACVP_COMMIT/gen-val/json-files/SLH-DSA-$d-FIPS205/$f" \
                || { echo "## could not download SLH-DSA-$d-FIPS205/$f"; return 1; }
        done
        echo "   SLH-DSA-$d-FIPS205/internalProjection.json: git blob $(git hash-object "$LW/acvp/$d/internalProjection.json")"
    done
    python3 -I "$HERE/common/acvp_to_text.py" "$LW/acvp" "$LV" | { column -c 160 2>/dev/null || cat; } \
        && touch "$LV/.done"
}

# Vector files of each part.
l_files() {
    local f
    case "$1" in
        verify)  ls "$LV"/verify/*.txt ;;
        keygen)  ls "$LV"/keygen/*.txt ;;
        own)     ls "$LV"/own/*.txt ;;
        sign-f)  ls "$LV"/sign/*f.txt ;;
        sign-s)  ls "$LV"/sign/*s.txt ;;
        # sample of sigGen with the "s" sets for the slower languages: the first vector of each group
        # (deterministic / randomized x external pure / external pre-hash / internal) = 6 per set
        sign-s-sample) mkdir -p "$LV/sample"
                 for f in "$LV"/sign/*s.txt; do awk -F'|' '!seen[$4 "|" $5 "|" $7]++' "$f" >"$LV/sample/$(basename "$f")"; done
                 ls "$LV"/sample/*.txt ;;
        # for the slowest implementation (Dart): the whole own cases with the "f" sets, and with the "s" sets only those
        # that do not sign successfully (P0, P2, P3, P7-P10); and a single sigGen signature per "s" set (the first
        # deterministic one of the external pure interface)
        own-f)   ls "$LV"/own/*f.txt ;;
        own-s-verify) mkdir -p "$LV/own-s-verify"
                 for f in "$LV"/own/*s.txt; do grep -v '^G|P[1456]|' "$f" >"$LV/own-s-verify/$(basename "$f")"; done
                 ls "$LV"/own-s-verify/*.txt ;;
        sign-s-mini) mkdir -p "$LV/mini"
                 for f in "$LV"/sign/*s.txt; do awk -F'|' '$4 == "external" && $5 == "pure" && $7 == "1" {print; exit}' "$f" >"$LV/mini/$(basename "$f")"; done
                 ls "$LV"/mini/*.txt ;;
        # only the groups of the internal interface (for Bouncy Castle Java with --protected)
        internal) mkdir -p "$LV/internal"
                 for f in "$LV"/verify/*.txt "$LV"/sign/*.txt; do
                     grep '|internal|' "$f" >"$LV/internal/$(basename "$(dirname "$f")")-$(basename "$f")"
                 done
                 ls "$LV"/internal/*.txt ;;
        *) echo "unknown part: $1" >&2 ;;
    esac
}

# l_run <library> <part> <command...>: runs the command on the files of the part and summarizes the output.
l_run() {
    local lib="$1" part="$2"; shift 2
    local out="$LS/$lib-$part.out" t0=$SECONDS
    echo "## $lib · $part  ($(date -u '+%d-%m-%Y %H:%M UTC'))"
    "$@" $(l_files "$part") >"$out" 2>&1
    echo "   (exit code $?, $((SECONDS - t0)) s)"
    l_summary "$out"
    grep '^# fingerprints' "$out" || true
}

# The parts to run: PARTS if set, otherwise the default of the library.
l_parts() { echo "${PARTS:-$*}"; }

# ---------------------------------------------------------------------------------------------------------------------
# Rust: slh-dsa 0.1.0 and 0.2.0-rc.5 (RustCrypto), fips205 0.5.0 and purecrypto 0.10.6, from crates.io (Cargo.lock
# records the checksum of every archive). Release profile.
l_rust() {
    local c="$1" p; shift
    l_init; l_vectors || return 1; l_src rust
    echo "#### $(rustc --version), test crate rust/"
    ( cd "$LSRC/rust" && cargo build --release -q ) >"$LS/rust-build.log" 2>&1 \
        || { echo "## DOES NOT BUILD"; grep -E '^(error|warning: unused)' -A6 "$LS/rust-build.log" | head -60; return 1; }
    awk '/^name = "(slh-dsa|fips205|purecrypto)"/{n=$3; getline v; getline s; getline k; print "   crates.io", n, v, k}' "$LSRC/rust/Cargo.lock"
    for p in $(l_parts "$@"); do l_run "rust-$c" "$p" "$CARGO_TARGET_DIR/release/slhdsa-rust" "$c"; done
}
lang_rust_slh01()      { l_rust slh01 verify keygen own sign-f sign-s; }
lang_rust_slh02()      { l_rust slh02 verify keygen own sign-f sign-s; }
lang_rust_fips205()    { l_rust fips205 verify keygen own sign-f sign-s; }
lang_rust_purecrypto() { l_rust purecrypto verify keygen own sign-f sign-s; }

# ---------------------------------------------------------------------------------------------------------------------
# Java: Bouncy Castle bcprov-jdk18on 1.87 from Maven Central (checked against the published .sha1), lightweight API.
lang_java_bc() {
    local D JAR="bcprov-jdk18on-1.87.jar" U="https://repo1.maven.org/maven2/org/bouncycastle/bcprov-jdk18on/1.87" p
    l_init; l_vectors || return 1; D="$LW/java"
    mkdir -p "$D"
    [ -f "$D/$JAR" ] || curl -sSfL -o "$D/$JAR" "$U/$JAR" || { echo "## could not download $JAR"; return 1; }
    echo "#### Bouncy Castle $JAR from Maven Central: sha256 $(sha256sum "$D/$JAR" | cut -c1-64);" \
         "sha1 $([ "$(sha1sum "$D/$JAR" | cut -c1-40)" = "$(curl -sSfL "$U/$JAR.sha1" | cut -c1-40)" ] && echo matches || echo 'DOES NOT MATCH') the published .sha1"
    echo "   $(java -version 2>&1 | head -1)"
    rm -rf "$D/classes"; mkdir -p "$D/classes"
    javac -encoding UTF-8 -cp "$D/$JAR" -d "$D/classes" "$HERE/java/SlhdsaBC.java" 2>"$LS/java-javac.log" \
        || { echo "## javac fails:"; head -30 "$LS/java-javac.log"; return 1; }
    # "internal": the protected methods internalGenerateSignature / internalVerifySignature, through a subclass
    for p in $(l_parts verify keygen own sign-f internal sign-s); do
        if [ "$p" = internal ]; then l_run java-bc "$p" java -cp "$D/$JAR:$D/classes" SlhdsaBC --protected
        else l_run java-bc "$p" java -cp "$D/$JAR:$D/classes" SlhdsaBC; fi
    done
}

# ---------------------------------------------------------------------------------------------------------------------
# Go: one module (go/) with one program per library; proxy.golang.org with the checksums of go.sum.
l_go() {
    local c="$1" p; shift
    l_init; l_vectors || return 1; l_src go
    echo "#### $(go version)"
    ( cd "$LSRC/go" && go mod tidy ) >"$LS/go-tidy.log" 2>&1 || { echo "## go mod tidy failed"; tail -20 "$LS/go-tidy.log"; return 1; }
    grep -E '^(github.com/cloudflare/circl|github.com/emmansun/gmsm|github.com/trailofbits/go-slh-dsa) v[^ /]* h1' "$LSRC/go/go.sum" | sed 's/^/   go.sum: /'
    ( cd "$LSRC/go" && go build -o "$LB/go-$c" "./$c" ) >"$LS/go-$c-build.log" 2>&1 \
        || { echo "## DOES NOT BUILD"; head -30 "$LS/go-$c-build.log"; return 1; }
    for p in $(l_parts "$@"); do l_run "go-$c" "$p" "$LB/go-$c"; done
}
lang_go_circl()       { l_go circl verify keygen own sign-f sign-s; }
lang_go_gmsm()        { l_go gmsm verify keygen own sign-f sign-s; }
lang_go_trailofbits() { l_go trailofbits verify keygen own sign-f sign-s; }
# cross-check of the empty message: a CIRCL signature verified with gmsm (own case)
lang_go_cross()       { l_go cross own; }

# ---------------------------------------------------------------------------------------------------------------------
# JavaScript: packages from registry.npmjs.org at the versions pinned in js/package.json, without install scripts;
# package-lock.json records the "integrity" checksum of every archive.
lang_js_noble() {
    local p
    l_init; l_vectors || return 1; l_src js
    echo "#### node $(node --version), npm $(npm --version)"
    ( cd "$LSRC/js" && npm install --ignore-scripts --no-audit --no-fund ) >"$LS/npm-install.log" 2>&1 \
        || { echo "## npm install failed"; tail -20 "$LS/npm-install.log"; return 1; }
    ( cd "$LSRC/js" && node -e 'const l=require("./package-lock.json").packages; for (const [k,v] of Object.entries(l)) if (k) console.log("   npm", k.replace("node_modules/",""), v.version, v.integrity)' )
    for p in $(l_parts verify keygen own sign-f sign-s-sample); do l_run js-noble "$p" node "$LSRC/js/slhdsa_npm.mjs" noble; done
}

# ---------------------------------------------------------------------------------------------------------------------
# Python: a virtual environment in $W/languages/venv; SLH-DSA and pqcrypto from PyPI at the versions pinned in
# python/requirements.txt (the sha256 of each wheel is printed).
l_python() {
    local c="$1" p; shift
    l_init; l_vectors || return 1
    [ -x "$LW/venv/bin/python" ] || python3 -m venv "$LW/venv"
    "$LW/venv/bin/pip" install -q --disable-pip-version-check -r "$HERE/python/requirements.txt" >"$LS/pip.log" 2>&1 \
        || { echo "## pip failed"; tail -20 "$LS/pip.log"; return 1; }
    echo "#### $("$LW/venv/bin/python" --version), $("$LW/venv/bin/pip" --version | cut -d' ' -f1-2)"
    "$LW/venv/bin/pip" show -f SLH-DSA pqcrypto 2>/dev/null | grep -E '^(Name|Version)|\.so' | sed 's/^/   /'
    "$LW/venv/bin/pip" download -q --no-deps -d "$LW/pip-dl" -r "$HERE/python/requirements.txt" >/dev/null 2>&1 \
        && sha256sum "$LW"/pip-dl/* | sed 's|/.*/||; s/^/   sha256 /'
    for p in $(l_parts "$@"); do l_run "python-$c" "$p" "$LW/venv/bin/python" -I "$HERE/python/slhdsa_py.py" "$c"; done
}
lang_python_slhdsa()   { l_python slhdsa verify keygen own sign-f sign-s-sample; }
lang_python_pqcrypto() { l_python pqcrypto verify keygen own sign-f sign-s; }

# ---------------------------------------------------------------------------------------------------------------------
# C#: BouncyCastle.Cryptography from nuget.org (version pinned in csharp/SlhdsaBC.csproj), net10.0.
lang_csharp_bc() {
    local f p
    l_init; l_vectors || return 1; l_src csharp
    echo "#### dotnet $(dotnet --version)"
    ( cd "$LSRC/csharp" && dotnet build -c Release -nologo -v q -o "$LB/csharp" ) >"$LS/csharp-build.log" 2>&1 \
        || { echo "## DOES NOT BUILD"; grep -E 'error' "$LS/csharp-build.log" | sort -u | head -20; return 1; }
    for f in "$NUGET_PACKAGES"/bouncycastle.cryptography/*/*.nupkg.sha512; do
        echo "   nuget.org BouncyCastle.Cryptography $(basename "$(dirname "$f")") sha512(base64)=$(cat "$f")"
    done
    for p in $(l_parts verify keygen own sign-f sign-s); do l_run csharp-bc "$p" dotnet "$LB/csharp/SlhdsaBC.dll"; done
}

# ---------------------------------------------------------------------------------------------------------------------
# Dart: official stable SDK (storage.googleapis.com/dart-archive, checked against its .sha256sum) and pqcrypto from
# pub.dev at the version pinned in dart/pubspec.yaml (pubspec.lock records the sha256 of the archive). Compiled to
# native code.
l_get_dart() {
    local U=https://storage.googleapis.com/dart-archive/channels/stable/release/3.14.1/sdk/dartsdk-linux-x64-release.zip
    mkdir -p "$LW/downloads" && ( cd "$LW/downloads" && curl -sSfLO "$U" && curl -sSfLO "$U.sha256sum" \
        && sha256sum -c dartsdk-linux-x64-release.zip.sha256sum ) && unzip -q -o "$LW/downloads/dartsdk-linux-x64-release.zip" -d "$LW"
}
lang_dart_pqcrypto() {
    local DT p
    l_init; l_vectors || return 1; DT="$LW/dart-sdk/bin/dart"
    [ -x "$DT" ] || l_get_dart >"$LS/dart-download.log" 2>&1 || { echo "## could not download the Dart SDK"; tail -5 "$LS/dart-download.log"; return 1; }
    l_src dart
    echo "#### $("$DT" --version 2>&1)"
    ( cd "$LSRC/dart" && "$DT" pub get && "$DT" compile exe bin/slhdsa.dart -o "$LB/dart-slhdsa" ) >"$LS/dart-build.log" 2>&1 \
        || { echo "## DOES NOT BUILD"; tail -20 "$LS/dart-build.log"; return 1; }
    awk '/^  pqcrypto:/{n=1} n && /sha256:/{print "   pub.dev pqcrypto sha256", $2} n && /version:/{print "  ", $0; n=0}' "$LSRC/dart/pubspec.lock"
    for p in $(l_parts verify keygen sign-f own-f own-s-verify sign-s-mini); do l_run dart-pqcrypto "$p" "$LB/dart-slhdsa"; done
}

# ---------------------------------------------------------------------------------------------------------------------
# Swift: official swift.org toolchain for Ubuntu 24.04 (download.swift.org), checked with its GPG signature and the
# swift.org keys (in a GNUPGHOME of its own inside $W/languages), as in ../small-packages. SwiftSPHINCS and BigInt call
# SecRandomCopyBytes (Apple's Security.framework, which does not exist on Linux): they are put in edit mode (swift
# package edit, at the revision pinned by Package.resolved) and swift/shim/SecRandomLinux.swift, which only provides
# system randomness, is added to each.
l_get_swift() {
    local U=https://download.swift.org/swift-6.4.2-release/ubuntu2404/swift-6.4.2-RELEASE/swift-6.4.2-RELEASE-ubuntu24.04.tar.gz
    local F="$LW/downloads/$(basename "$U")"
    export GNUPGHOME="$LW/gnupg"; mkdir -p -m 700 "$GNUPGHOME"; mkdir -p "$LW/downloads" "$LW/swift"
    # the swift.org keys are served compressed (Content-Encoding): --compressed
    { [ -s "$F" ] || curl -sSfL "$U" -o "$F"; } && curl -sSfL "$U.sig" -o "$F.sig" \
        && curl -sSfL --compressed https://www.swift.org/keys/all-keys.asc -o "$LW/downloads/swift-keys.asc" \
        && gpg --batch --quiet --import "$LW/downloads/swift-keys.asc" && gpg --batch --verify "$F.sig" "$F" \
        && tar xzf "$F" -C "$LW/swift" --strip-components=1
}
lang_swift_sphincs() {
    local SW D T dep p
    l_init; l_vectors || return 1; SW="$LW/swift/usr/bin/swift"; D="$LSRC/swift"
    [ -x "$SW" ] || l_get_swift >"$LS/swift-download.log" 2>&1 || { echo "## could not download the Swift toolchain"; tail -5 "$LS/swift-download.log"; return 1; }
    l_src swift
    export HOME="$LW/swift-home"; mkdir -p "$HOME"
    echo "#### $("$SW" --version 2>&1 | head -1)"
    T=$(ls "$LW"/downloads/swift-*.tar.gz 2>/dev/null | head -1)
    echo "   signature of $(basename "$T"): $(GNUPGHOME="$LW/gnupg" gpg --batch --verify "$T.sig" "$T" 2>&1 | grep -E 'Good|BAD' | head -1)"
    ( cd "$D" && "$SW" package resolve ) >"$LS/swift-resolve.log" 2>&1 || { echo "## swift package resolve failed"; tail -20 "$LS/swift-resolve.log"; return 1; }
    for dep in BigInt SwiftSPHINCS; do
        [ -d "$D/Packages/$dep" ] || ( cd "$D" && "$SW" package edit "$dep" ) >>"$LS/swift-resolve.log" 2>&1
        cp "$D/shim/SecRandomLinux.swift" "$D/Packages/$dep/Sources/$dep/SecRandomLinux.swift"
        echo "   $dep: $(git -C "$D/Packages/$dep" describe --tags --always 2>/dev/null) $(git -C "$D/Packages/$dep" rev-parse HEAD 2>/dev/null)," \
             "changes: $(git -C "$D/Packages/$dep" status --porcelain | tr '\n' ' ')"
    done
    python3 -I -c 'import json,sys
for p in json.load(open(sys.argv[1]))["pins"]: print("   Package.resolved:", p["identity"], p["state"].get("version"), p["state"].get("revision"))' "$D/Package.resolved"
    ( cd "$D" && "$SW" build -c release ) >"$LS/swift-build.log" 2>&1 \
        || { echo "## DOES NOT BUILD"; grep -E 'error:' "$LS/swift-build.log" | sort -u | head -20; return 1; }
    for p in $(l_parts verify keygen own sign-f sign-s-sample); do l_run swift-sphincs "$p" "$D/.build/release/slhdsa-swift"; done
}
