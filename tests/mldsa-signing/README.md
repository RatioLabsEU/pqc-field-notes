# ML-DSA signing: Wycheproof vectors

Runs the [Wycheproof](https://github.com/C2SP/wycheproof) ML-DSA signing vectors (`mldsa_NN_sign_seed_test.json` and `mldsa_NN_sign_noseed_test.json`, commit `65ca494727a5`: 159 / 183 / 165 vectors for ML-DSA-44 / -65 / -87) against ML-DSA implementations in C and C++ and in other languages, through their public interfaces.

The vectors contain deterministic signatures that must match byte for byte, boundary cases of the rejection loop, a signature with non-zero `rnd`, a context that is too long, private keys of the wrong length, expanded private keys with coefficients out of range (`InvalidPrivateKey`), and "Internal" vectors that give `mu` instead of the message (used only where the public interface can sign an external `mu`).

## C and C++ libraries

| Argument | Library | Version | Variants | Notes |
|---|---|---|---|---|
| `wolfssl` | wolfSSL | development branch at `511ea63482eb`, `--enable-intelasm --enable-mldsa` | `auto`, `no-avx512`, `no-avx2` | the seed length is not a parameter and the context length is one byte: those vectors are "rejected by the adapter" |
| `openssl` | OpenSSL | development branch at `354f1cf64842` | | |
| `boringssl` | BoringSSL | development branch at `12cb59022ae9` | | signs only with its own randomness; no import of an expanded key |
| `aws-lc` | AWS-LC | development branch at `784feabf5fe3` | | signs only with its own randomness |
| `symcrypt` | SymCrypt | development branch at `286762b7730e` | | the randomness is supplied through its callback, so signatures are compared |
| `liboqs` | liboqs | 0.16.0 | `dist` (optimized code chosen at run time), `generic` (portable C) | expanded keys only; the randomness is supplied through `OQS_randombytes_custom_algorithm`; no external `mu` |
| `botan` | Botan | development branch at `3a5a820fa54e` | | no external `mu` |
| `leancrypto` | leancrypto | 1.9.1 tag | `def` (AVX2 chosen at run time), `c` (`-Ddisable-asm=true`) | |

All but leancrypto are built by [`../major-libraries/run.sh`](../major-libraries/), at the same commits and with the same options; `run.sh` calls it for those not yet built under `$WORK`. As a side effect it runs the verification vectors on them again. Each library has a small adapter in `c/` for the shared harness `c/sign_harness.h`. Every library is run with the message interface and, where it has one, again signing an external `mu` (`MODE=mu`). Every signature produced is verified again with OpenSSL (`c/cross_verify.c`, the `-> cross-verification` lines), and at the end the signatures made with the `InvalidPrivateKey` keys are compared across libraries (`c/compare_invalid.sh`).

Summary line of the C harness: `match` (deterministic signature equal to the expected one), `random` (the library chose its own randomness: not compared, verified with OpenSSL), `INVALID ACCEPTED`, `valid rejected`, `different signatures`, `pk differs` (public key derived by the library, where it returns one), `rejected by the adapter` (the interface cannot take the input; counted apart, never as a pass) and `no interface`.

## Other languages

| Argument | Implementation | Version | Variants | Notes |
|---|---|---|---|---|
| `go` | Go `crypto/mldsa`; CIRCL | Go 1.27.3; CIRCL `31be93db4772` | message and `mu` | Go: imports the private key from the seed only |
| `java` | Bouncy Castle | bcprov-jdk18on 1.87 (Maven Central) | message and `mu` | |
| `jdk` | OpenJDK (Eclipse Temurin) | 24.0.2, 25.0.5.1, 26.0.2.1, 27.0.1.1 in our run | `def`, `int` (`-Xint`) | no context, no external `mu`; 24 does not import seeds (the expanded key derived from the seed is used) |
| `rust` | RustCrypto `ml-dsa`; libcrux `libcrux-ml-dsa` | 0.1.2 (`8d3230a53453`); 0.0.12 (`24330863b3d1`) | libcrux automatic, portable, AVX2 | libcrux: no external `mu` |
| `zig` | Zig standard library | 0.17.1, 0.16.0, development build (0.18.0-dev.1260+833623422 in our run) | `ReleaseSafe`, `ReleaseFast` | no external `mu` |
| `npm` | `@noble/post-quantum`, `noqtis`, `@theqrl/mldsa87` | 0.7.1, 0.2.2, 2.2.0 | message and `mu` | `@theqrl/mldsa87`: ML-DSA-87 only, no external `mu` |
| `python` | `dilithium-py`, `pqcrypto` (PyPI) | 1.5.1, 1.0.0 | message and `mu` (`pqcrypto`: message only) | `pqcrypto`: no seed import, signs only with its own randomness |
| `nuget` | BouncyCastle.Cryptography; `Waher.Security.PQC` | 2.7.0 (our run also 2.8.0-beta.349, with `BC_VERSIONS`); 1.2.0 and 1.3.0 (`WAHER_VERSIONS`) | `Waher.Security.PQC`: message and `mu` | BouncyCastle.Cryptography: no external `mu` |
| `go-small` | `tink-go`; `gmsm` | v2.9.0; v0.45.4 | `gmsm` with its assembly and with `-tags purego` | `tink-go`: seed import only, no context, no external `mu`, own randomness only |
| `rust-small` | `cryptoxide`, `purecrypto`, `macula-mldsa` | 0.6.7, 0.10.6, 0.3.0 | `macula-mldsa` public and internal interface | `macula-mldsa` public interface: own randomness only |
| `swift` | SwiftDilithium | 3.6.0 | | expanded key only, no external `mu`, no fixed randomness; Linux platform shim as in [`../small-packages`](../small-packages/) |
| `php` | `paragonie/pqcrypto_compat` | 0.3.4 | `public`, `internal` | seed import only; the public interface signs with its own randomness |
| `dart` | `pqcrypto` (pub.dev) | 0.4.4 | | no external `mu` |

`languages.sh` holds these parts; `common/vectors_to_text.py` converts the vectors and `common/classify.py` compares each program's raw output with the expected result. Where a library signs only with its own randomness, `classify.py` checks that the signature verifies with the vector's public key, using `dilithium-py` 1.5.1. Its total line counts `identical signature`, `verified only`, `correct rejection`, `INVALID ACCEPTED`, `valid rejected`, `valid DIFFERENT`, `signature does not verify` and `no interface`.

## Requirements

Linux x86_64 with git, curl and python3 with venv. Everything is downloaded and built under `$WORK` (default `~/pqc-field-notes-work`); nothing is installed system-wide.

- C libraries: gcc, g++, cmake, make, perl, autoconf, automake, libtool and xxd (meson and ninja go in a virtual environment).
- `go`, `go-small`: Go 1.27.3 (downloaded from go.dev if the `go` on the PATH is another version). `java`: a JDK. `rust`, `rust-small`: rustup and cargo. `npm`: Node.js and npm. `nuget`: the .NET 10 SDK. `php`: PHP 8.1 or later and Composer.
- `zig`, `jdk`, `swift`, `dart`: the toolchains are downloaded and checked (Zig against ziglang.org's index, OpenJDK from api.adoptium.net, Swift 6.4.2 for Ubuntu 24.04 with its GPG signature, the Dart SDK 3.14.1 with its published sha256).

## Run

```sh
./run.sh                                  # everything
./run.sh openssl liboqs leancrypto        # some C libraries
./run.sh go java rust                     # some other languages
BC_VERSIONS="2.7.0 2.8.0-beta.349" ./run.sh nuget
```

`languages.sh` lists further variables (`JDK_VERSIONS`, `JDK_MODES`, `ZIG_VERSIONS`, `ZIG_MODES`).

## Expected output

No valid vector gives a signature different from the expected one, and every signature made with the library's own randomness verifies: `different signatures=0` and `pk differs=0/…` on every C line, `valid DIFFERENT=0` and `signature does not verify=0` on every other line.

- `INVALID ACCEPTED=2` per parameter set (the two `InvalidPrivateKey` keys, which these implementations sign with): liboqs (`dist` and `generic`), leancrypto (`def` and `c`), CIRCL, Bouncy Castle Java and C#, OpenJDK 24 to 27, libcrux, Zig 0.16.0 and 0.17.1, `dilithium-py`, `pqcrypto` (PyPI), `macula-mldsa` and SwiftDilithium. `pqcrypto` (Dart): `INVALID ACCEPTED=3`, the third being the "long private key" vector.
- `valid rejected=3` per parameter set: `gmsm` (the three vectors with an empty message) and `pqcrypto` (PyPI) (the three with a 255-byte context; reported by someone else in [backbone-hq/pqcrypto-rust#1](https://github.com/backbone-hq/pqcrypto-rust/issues/1)).
- Everything else: `INVALID ACCEPTED=0` and `valid rejected=0`.
- The `InvalidPrivateKey` signatures of liboqs and leancrypto are identical (the last section of `results/c-libraries.log`), and they verify with OpenSSL.

| Log | Equivalent command |
|---|---|
| `results/c-libraries.log` | `./run.sh wolfssl openssl boringssl aws-lc symcrypt liboqs botan leancrypto` |
| `results/c-libraries-build.log` | the build step of that run (`../major-libraries/run.sh` and leancrypto) |
| `results/go.log` | `./run.sh go` |
| `results/java-rust-jdk.log` | `./run.sh java rust jdk` |
| `results/zig.log` | `./run.sh zig` |
| `results/npm-python-nuget.log` | `BC_VERSIONS="2.7.0 2.8.0-beta.349" ./run.sh npm python nuget`, from before `Waher.Security.PQC` was added to `nuget` |
| `results/nuget-waher.log` | `./run.sh nuget`, on 22 December 2026 |
| `results/go-rust-small.log` | `./run.sh go-small rust-small` |
| `results/dart-swift-php.log` | `./run.sh dart swift php` |

Every log in results/ comes from a run of the scripts in this folder, as published here (with `../major-libraries` beside it), on 21 November 2026, on a GitHub Codespace: Linux 6.8.0-1070-azure x86_64, Ubuntu 24.04, 2 cores, Intel Xeon Platinum 8573C with AVX2 and AVX-512, gcc 13.3.0. Each log is the output of the command in the table above, run with `WORK` under `/tmp`; `results/c-libraries-build.log` is the `$WORK/mldsa-signing/c/build.log` written by the first command. No log is left from our earlier run of the Spanish-language version of this code.

The logs are unedited, except that the absolute path of the working directory is shown as `$WORK` and the e-mail address in the user ID of the Swift release key as `<address removed>`. Every count in them is the same as in that earlier run, except the three Botan lines of `results/c-libraries-build.log`, which now come from the verification adapter of `../major-libraries` as corrected on 21 November 2026 (see its README): all 180, 210 and 241 vectors, with no discrepancy, instead of the 173, 203 and 234 with an empty context.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
