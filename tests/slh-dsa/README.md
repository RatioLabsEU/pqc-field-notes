# SLH-DSA: NIST ACVP vectors and edge cases of our own

Runs the NIST ACVP vectors for SLH-DSA (FIPS 205) against SLH-DSA implementations in C and C++ and in other languages, through their public interfaces. The vectors are `gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json` of [usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server): 120 keyGen, 624 sigGen and 504 sigVer vectors over the 12 parameter sets (10 / 52 / 42 per set). The C part uses commit `975de31eb83d` and the other languages commit `a7f283cdc87d`; the SLH-DSA files are the same in both. Wycheproof has no SLH-DSA vectors.

The NIST vectors are known-answer tests with few edge cases, so we also run **edge cases of our own, which are not NIST vectors**: a 255-byte context, a 256-byte context (signing must fail, verification must reject), an empty message, an empty context, both empty, signatures one byte short or long, and public keys one byte short or long. They are labelled `OWN` in the C part (`c/own_cases.c`, 15 per parameter set, signed with the reference code) and `own` in the other languages (`common/acvp_to_text.py`, cases P0 to P10, 11 per parameter set, built from a NIST sigGen vector).

ACVP has groups for the external interface (pure and with pre-hash, HashSLH-DSA) and the internal one, deterministic and randomized. Each implementation is run through the interfaces it offers publicly; the rest counts as `no interface`. A pre-hash that an implementation refuses because it is weaker than the parameter set (its own policy) counts as `refused by policy` in the C part and as `no interface` with that reason in the other languages.

## C and C++ libraries

| Argument | Library | Version | Build | Notes |
|---|---|---|---|---|
| `sphincsplus` | SPHINCS+ reference code | branch `bas/fips205` at `ef36d20ff358`, `ref/` | one build per parameter set | the baseline; every group |
| `openssl` | OpenSSL | development branch at `354f1cf64842` | `no-shared no-tests no-docs` | no HashSLH-DSA |
| `boringssl` | BoringSSL | development branch at `12cb59022ae9` | Release | SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-256f only; no internal interface; signs only with its own randomness (signatures verified, not compared) |
| `wolfssl` | wolfSSL | development branch at `511ea63482eb` | `--enable-intelasm --enable-slhdsa=yes,sha2` | modes `auto`, `no-avx512`, `no-avx2`; the context length is one byte |
| `liboqs` | liboqs | 0.16.0 | the 156 SLH-DSA variants only, `OQS_DIST_BUILD` | no internal interface; key generation from the seed and deterministic signing are emulated by supplying the bytes through `OQS_randombytes_custom_algorithm`; the public key is passed without a length |
| `botan` | Botan | development branch at `3a5a820fa54e` | minimized, modules `slh_dsa_sha2`, `slh_dsa_shake`, `system_rng` | no context string (its source carries "TODO: add API for context"), no HashSLH-DSA, no internal interface |
| `leancrypto` | leancrypto | 1.9.1 tag | meson defaults (AVX2 chosen at run time), static | SHAKE parameter sets only |

keyGen and sigVer run on the 12 parameter sets. sigGen runs on the sets in `SIGGEN_SETS`: by default the six "f" sets and SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-128s, because signing with the "s" sets is slow. A second pass signs with the other four "s" sets (see Run). Each library has an adapter in `c/` for the shared harness `c/slhdsa_harness.h`.

## Other languages

| Argument | Implementation | Version | Interfaces used |
|---|---|---|---|
| `rust-slh01`, `rust-slh02` | RustCrypto `slh-dsa` | 0.1.0, 0.2.0-rc.5 (crates.io) | external pure, internal (documentation-hidden functions); deterministic and with fixed randomness |
| `rust-fips205` | `fips205` | 0.5.0 (crates.io) | external pure and pre-hash (all 12 hashes) |
| `rust-purecrypto` | `purecrypto` | 0.10.6 (crates.io) | external pure |
| `java-bc` | Bouncy Castle | bcprov-jdk18on 1.87 (Maven Central) | external pure, pre-hash with the hash fixed by the parameter set; internal through protected methods with `PARTS=internal` |
| `csharp-bc` | BouncyCastle.Cryptography | 2.7.0 (nuget.org) | external pure, pre-hash with the fixed hash |
| `go-circl` | CIRCL | v1.6.5 | external pure and pre-hash (all 12 hashes) |
| `go-gmsm` | `gmsm` | v0.45.4 | external pure |
| `go-trailofbits` | `go-slh-dsa` (Trail of Bits) | v0.1.0 | external pure; no key generation from seeds |
| `go-cross` | CIRCL and `gmsm` | as above | a CIRCL signature of the empty message, verified with `gmsm`; and `SLHSign` of `go-slh-dsa` with `rand = nil` |
| `js-noble` | `@noble/post-quantum` | 0.7.1 (npm) | external pure, pre-hash (weaker hashes refused by policy), internal |
| `python-slhdsa` | `SLH-DSA` | 0.2.5 (PyPI) | external pure, pre-hash, internal; randomized signatures only verified |
| `python-pqcrypto` | `pqcrypto` | 1.0.0 (PyPI) | external pure and pre-hash; signs only with its own randomness (verified, not compared); no key generation from seeds |
| `dart-pqcrypto` | `pqcrypto` | 0.4.4 (pub.dev) | external pure and pre-hash (all 12 hashes) |
| `swift-sphincs` | SwiftSPHINCS | 3.5.0 | external pure and pre-hash; randomized signatures only verified; Linux platform shim as in [`../small-packages`](../small-packages/) |

`languages.sh` documents the parts (`PARTS`: `verify`, `keygen`, `own`, `sign-f`, `sign-s`, `sign-s-sample`, `sign-s-mini`, `own-f`, `own-s-verify`, `internal`) and the defaults of each library, which are the parts of our run. `@noble/post-quantum`, `SLH-DSA` (PyPI) and SwiftSPHINCS sign a sample of six vectors per "s" set, and `pqcrypto` (Dart) one. `common/summarize_logs.py` sums the logs per library and checks that the deterministic signatures of the own cases (P1, P4, P5, P6) agree across libraries.

## Requirements

Linux x86_64 with git, curl, python3 with venv, gpg and unzip. Everything is downloaded and built under `$WORK` (default `~/pqc-field-notes-work`); nothing is installed system-wide.

- C libraries: gcc, g++ (C++20), cmake, make, perl, autoconf, automake and libtool (meson and ninja go in a virtual environment).
- Other languages: rustup and cargo (`rust-*`), a JDK (`java-bc`), Go 1.27 (`go-*`), Node.js and npm (`js-noble`), the .NET 10 SDK (`csharp-bc`). The Dart SDK 3.14.1 and the Swift 6.4.2 toolchain for Ubuntu 24.04 are downloaded and checked (sha256, GPG signature).

Signing with the "s" sets takes long: in our run, on a 2-core machine, the first C pass took about 17 minutes and the second about 37; `fips205` alone took 736 s for the "s" sets. On a busier machine we have seen three times that.

## Run

```sh
./run.sh                                   # everything
./run.sh openssl wolfssl                   # some C libraries
WOLF_MODES=auto ./run.sh wolfssl
./run.sh rust-slh02 go-circl go-cross      # some other languages
PARTS="verify keygen" ./run.sh js-noble
PARTS=internal ./run.sh java-bc

# second C pass: sigGen with the other four "s" sets
SIGGEN_ONLY=1 WOLF_MODES=auto SIGGEN_SETS="SLH-DSA-SHA2-192s SLH-DSA-SHAKE-192s SLH-DSA-SHA2-256s SLH-DSA-SHAKE-256s" \
  ./run.sh openssl wolfssl leancrypto botan liboqs sphincsplus
```

`run.sh` also takes `OUT_DIR` (where the full output of each C test program is kept).

## Expected output

With the NIST vectors, no discrepancy in any implementation: `INVALID ACCEPTED=0`, `valid rejected=0`, `DIFFERENT=0` and `errors=0` on every C line; `valid rejected 0`, `INVALID ACCEPTED 0`, `different 0` and `signatures not verifying 0` on every other line. With our own cases, the same, except `gmsm`.

C libraries, vectors run (and not run) over all parameter sets, from `results/c-libraries.log` and, for the second pass, `results/c-libraries-s.log`:

| Library | keyGen | sigVer | sigGen | OWN sigVer / sigGen |
|---|---|---|---|---|
| sphincsplus | 120 | 504 | 416 + 208 | 96 (24 no interface) / 40 + 20 |
| OpenSSL | 120 | 336 (168 no interface) | 224 + 112 (192 + 96 no interface) | 120 / 40 + 20 |
| BoringSSL | 20 | 30 (54 no interface) | 32, randomized and verified (72 no interface) | 20 / 10 |
| wolfSSL, each mode | 120 | 438 (66 refused by policy) | 328 (88 refused by policy); `auto` second pass 144 (64) | 96 (24 no interface) / 32 (8 no interface); `auto` second pass 16 (4) |
| liboqs | 120 | 336 (168 no interface) | 304 + 152 (112 + 56 no interface) | 96 (24 no interface) / 40 + 20 |
| Botan | 120 | 12 (492 no interface) | 16 + 8 (400 + 200 no interface) | 72 (48 no interface) / 16 + 8 |
| leancrypto | 60 | 212 (21 no interface, 19 refused by policy) | 160 + 72 (24 + 12 no interface, 24 + 20 refused by policy) | 60 / 20 + 10 |

The `no interface` OWN vectors are the 256-byte context where the context length is one byte (wolfSSL), every case with a non-empty context where there is no context parameter (Botan), and the public keys of the wrong length where the key is passed without a length (sphincsplus, liboqs). No C library refuses the empty message or the empty context.

Other languages (`python3 -I common/summarize_logs.py results/*.log` gives this table from our logs; vectors run, with `no interface` in brackets):

| Implementation | keyGen | sigVer | sigGen | own |
|---|---|---|---|---|
| RustCrypto `slh-dsa` 0.1.0 and 0.2.0-rc.5 | 120 | 336 (168) | 336 (288) | 132 |
| `fips205`, CIRCL | 120 | 336 (168) | 456 (168) | 132 |
| `purecrypto` | 120 | 168 (336) | 168 (456) | 132 |
| `go-slh-dsa` | 0 (120) | 168 (336) | 168 (456) | 132 |
| `gmsm` | 120 | 168 (336) | 168 (456) | 132, of which 24 `valid rejected` |
| Bouncy Castle Java and C# | 120 | 181 (323) | 192 (432) | 132 |
| Bouncy Castle Java, protected methods | | 168 | 168 | |
| `@noble/post-quantum` | 120 | 413 (91, policy) | 268 of a 348-vector sample (80, policy) | 132 |
| `SLH-DSA` (PyPI) | 120 | 504 | 348-vector sample | 132 |
| `pqcrypto` (PyPI) | 0 (120) | 336 (168) | 456 (168), all only verified | 132 |
| `pqcrypto` (Dart) | 120 | 336 (168) | 234 of 318 (84) | 108 |
| SwiftSPHINCS | 120 | 336 (168) | 252 of a 348-vector sample (96) | 132 |

- `gmsm` refuses to sign the empty message, with and without a context, in all 12 sets (`slhdsa: empty message`, `results/go-gmsm.log`). `results/go-cross.log`: a CIRCL signature of the empty message verifies with CIRCL and not with `gmsm`, in all 12 sets; and `SLHSign` of `go-slh-dsa` with `rand = nil` panics.
- The deterministic signatures of the own cases agree across all 13 implementations that make them (48 pairs of parameter set and case).

Every log in results/ comes from a run of the scripts in this folder, as published here, on 21 November 2026, on a GitHub Codespace: Linux 6.8.0-1070-azure x86_64, Ubuntu 24.04, 2 cores, Intel Xeon Platinum 8573C with AVX2 and AVX-512, gcc 13.3.0, with `WORK` under `/tmp`. `results/c-libraries.log` is `./run.sh sphincsplus openssl boringssl wolfssl liboqs botan leancrypto`; `results/c-libraries-s.log` is the second C pass shown under Run, with `OUT_DIR=$WORK/slh-dsa/c/out_s`; `results/c-libraries-build.log` is the `$WORK/slh-dsa/c/build.log` written by both passes (OpenSSL and BoringSSL copied from the builds of `../major-libraries/run.sh`, as `run.sh` does when they match); every other log is `./run.sh <library>` with the default parts. No log is left from our earlier run of the Spanish-language version of this code.

The logs are unedited, except that the absolute path of the working directory is shown as `$WORK` and the e-mail address in the user ID of the Swift release key as `<address removed>`. Every count line that is in both runs is the same; the earlier logs also had a few parts that these do not (an attempt at all own cases of `pqcrypto` (Dart) stopped after five sets, and extra sample passes of RustCrypto `slh-dsa` 0.2.0-rc.5 and SwiftSPHINCS). Three inputs were Spanish text in that run and are English text or plain bytes in this code: the message of the C `OWN` cases and the two fixed inputs of `go/cross`. The outcomes do not depend on their content, but the `OWN` signatures made by `c/own_cases.c` are not byte-identical to those of the earlier run.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
