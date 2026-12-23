# PQC field notes · RatioLabs

Notes and reproducible tests from our review of post-quantum cryptography implementations (ML-KEM, ML-DSA, SLH-DSA) and of the protocols that carry them (TLS 1.3, SSH).

We look for one thing: places where an implementation's behaviour departs from the standard. Our method is variant analysis and differential testing. We take a defect that has already been fixed somewhere, describe it as a pattern, and check whether the same pattern survives in other libraries, in other code paths of the same library, or in copies that were never updated.

The first two notes say the same thing: a defect was fixed in one place, and releases that are still installed elsewhere never received the fix or an advisory. The later ones look at code that fewer people test: processor-specific paths, and the many independent implementations in language runtimes and package registries. The notes of December 2026 close the library work (signing, 32-bit ARM, HQC and Classic McEliece, code reading) and move one layer up: what TLS 1.3 and SSH implementations do when a peer sends them a malformed post-quantum key share.

Every result here comes with the code that produced it.

## Articles

| Article | Notes and tests |
|---|---|
| Part 1 · [Does your post-quantum library follow the standard? We ran the public test vectors](https://ratiolabs.eu/research/pqc-field-notes-part-1/) (November 2026) | [`articles/part-1`](articles/part-1/) |
| Part 2 · [Do TLS and SSH reject bad post-quantum keys?](https://ratiolabs.eu/research/pqc-field-notes-part-2/) (December 2026) | [`articles/part-2`](articles/part-2/) |
| Part 3 · [What do the public post-quantum test vectors miss?](https://ratiolabs.eu/research/pqc-field-notes-part-3/) (December 2026) | [`articles/part-3`](articles/part-3/); the vectors are in [pqc-edge-vectors](https://github.com/RatioLabsEU/pqc-edge-vectors) |

The notes and tests of every article are in [`advisories/`](advisories/) and [`tests/`](tests/), listed below. Each article has a page under [`articles/`](articles/) that says which ones are its own.

## Results

The [results table](RESULTS.md) gives the state of each result on 19 December 2026. The [project page](https://ratiolabs.eu/research/pqc-field-notes/) has the summary and Report 1, which covers November and December 2026.

## Notes

| Date | Note | Summary |
|---|---|---|
| 2026-11 | [ML-DSA: an unfixed AVX2 verifier in liboqs 0.12–0.15, PQClean and three Rust crates](advisories/2026-mldsa-avx2-verifier/) | Two verifier defects fixed upstream in June 2026 are still present in downstream projects that copied the code earlier. Confirmed with the Wycheproof vectors |
| 2026-11 | [ML-KEM: keys that should be rejected are accepted by liboqs 0.12.0 and pqcrypto-mlkem 0.1.1](advisories/2026-mlkem-input-validation/) | Two packages built on reference ML-KEM code perform none of the FIPS 203 input checks |
| 2026-11 | [Processor-specific code paths: same vectors, every variant](advisories/2026-processor-paths/) | The same vectors on AVX-512, AVX2, NEON, RISC-V and s390x paths. No new discrepancy; it narrows the earlier notes to x86-64 |
| 2026-11 | [ML-KEM and ML-DSA outside the large C libraries: 30 implementations](advisories/2026-own-implementations/) | Twenty conform. The others miss an input check or refuse a legitimate edge case, all in current releases and all low severity |
| 2026-11 | [Zig standard library: ML-KEM decapsulation key import skips the hash check](advisories/2026-zig-mlkem-dk-hash-check/) | `SecretKey.fromBytes` accepts a decapsulation key with an altered hash, in 0.16.0 to current |
| 2026-11 | [ML-KEM: encapsulation keys that should be rejected are accepted by @noble/post-quantum before 0.6.0](advisories/2026-noble-mlkem-modulus-check/) | The modulus check was present but could not fail. Fixed in 0.6.0; earlier releases are still widely installed |
| 2026-11 | [ML-KEM: `mlkem` (npm) before 2.7.2 did not check the hash inside the decapsulation key](advisories/2026-mlkem-npm-dk-hash-check/) | `decap` accepted a decapsulation key with an altered hash. Reported privately; fixed by the maintainer in 3.0.0 and 2.7.2 two days later |
| 2026-11 | [SLH-DSA: libbitcoinpqc and PQMagic do not interoperate with FIPS 205 implementations](advisories/2026-slhdsa-interoperability/) | Two libraries documented as SLH-DSA (FIPS 205) produced signatures that a conforming implementation rejected, and the other way round. Both fixed since (27 and 30 November 2026). Not a security weakness |
| 2026-12 | [ML-KEM key exchange in TLS 1.3: hybrid and pure groups in eight implementations](advisories/2026-tls13-mlkem-key-exchange-conformance/) | Malformed key shares against RFC 10024 and the pure ML-KEM draft. All eight abort; the OpenSSL and BoringSSL clients send `internal_error` where `illegal_parameter` is required |
| 2026-12 | [Hybrid ML-KEM in TLS 1.3: the releases that are actually installed](advisories/2026-tls13-hybrid-older-releases/) | The same cases against first releases and distribution versions. Go, GnuTLS, NSS and rustls behave as today; OpenSSL 3.5.0 and wolfSSL up to 5.9.0 had defects that are fixed upstream |
| 2026-12 | [SSH hybrid post-quantum key exchange (RFC 10042): conformance of ten implementations](advisories/2026-ssh-hybrid-kex-conformance/) | The Dropbear server skipped the mandatory encapsulation key check, fixed in 2026.95; no security effect found. Only wolfSSH always sends the disconnect message the RFC requires |
| 2026-12 | [ML-DSA signing and SLH-DSA: no discrepancy with the public vectors](advisories/2026-mldsa-signing-and-slhdsa/) | Wycheproof signing vectors and NIST ACVP SLH-DSA vectors. No discrepancy; a table of who checks an expanded private key on import |
| 2026-12 | [ML-KEM: in wolfSSL 5.8.0 and 5.8.2 built with `--enable-intelasm`, the rejection secret does not depend on the key](advisories/2026-wolfssl-mlkem-rejection-secret/) | Fixed by wolfSSL in 5.8.4, a year before we looked, without an advisory. Not in a default build |
| 2026-12 | [HQC and Classic McEliece: AVX2 against reference](advisories/2026-hqc-mceliece-avx2-vs-reference/) | The optimized and reference variants agree on every vector and on altered ciphertexts and keys |
| 2026-12 | [32-bit ARM: the same vectors under emulation](advisories/2026-arm32/) | wolfSSL, OpenSSL, liboqs and others, with their ARM assembly where they have it. Nothing specific to 32 bits |
| 2026-12 | [Code reading for two patterns: test interfaces and input checks](advisories/2026-code-reading-two-patterns/) | Test-only deterministic interfaces reachable in production, and input checks that a secondary interface skips, across the major libraries |
| 2026-12 | [libgcrypt before 1.12.5: ML-DSA with an empty context is refused, and ML-KEM keys are not checked](advisories/2026-libgcrypt-mldsa-mlkem/) | Fixed in 1.12.5. A zero-length ML-DSA message cannot be passed through the plain interface, a limit of its data format |
| 2026-12 | [ML-DSA authentication in TLS 1.3: seven implementations](advisories/2026-tls13-mldsa-authentication/) | All seven reject altered ML-DSA signatures. wolfSSL 5.9.4 accepted a signature scheme of another ML-DSA level than the key; reported by us, fixed in 5.9.6 |

## Tests

| Directory | What it does |
|---|---|
| [`tests/mldsa-avx2-verifier`](tests/mldsa-avx2-verifier/) | Runs the Wycheproof ML-DSA verification vectors, and signatures with an out-of-bound `z`, against liboqs, PQClean, pqcrypto-mldsa and oqs; a separate script checks pqcrypto-dilithium |
| [`tests/mlkem-input-validation`](tests/mlkem-input-validation/) | Runs the Wycheproof ML-KEM vectors against liboqs and pqcrypto-mlkem |
| [`tests/major-libraries`](tests/major-libraries/) | The same vectors against the current code of the major libraries on x86_64, with their processor variants |
| [`tests/adapter-lengths`](tests/adapter-lengths/) | Passes to those libraries the inputs of the wrong length that the programs of `tests/major-libraries` answer themselves |
| [`tests/processor-paths`](tests/processor-paths/) | The same vectors on 64-bit ARM, RISC-V and s390x, cross-compiled and run under emulation |
| [`tests/openjdk`](tests/openjdk/) | OpenJDK 24 to 27, in five execution modes |
| [`tests/zig-std`](tests/zig-std/) | The Zig standard library |
| [`tests/c-libraries`](tests/c-libraries/) | libsodium, leancrypto, the Linux kernel ML-DSA verifier, strongSwan and Nettle |
| [`tests/rust-go`](tests/rust-go/) | Independent Rust and Go implementations |
| [`tests/python`](tests/python/) | Independent Python packages |
| [`tests/small-packages`](tests/small-packages/) | Dart, NuGet, npm, Swift and PHP packages |
| [`tests/other-architectures`](tests/other-architectures/) | Three of the above on ARM, RISC-V, PowerPC, LoongArch and s390x |
| [`tests/noble-mlkem-modulus-check`](tests/noble-mlkem-modulus-check/) | Runs the Wycheproof ML-KEM vectors against released versions of @noble/post-quantum |
| [`tests/mlkem-npm-dk-hash-check`](tests/mlkem-npm-dk-hash-check/) | Runs the Wycheproof ML-KEM vectors against released versions of the npm package mlkem |
| [`tests/slhdsa-interoperability`](tests/slhdsa-interoperability/) | Signs and verifies across libbitcoinpqc, btx, PQMagic and OpenSSL, and runs the NIST ACVP SLH-DSA vectors |
| [`tests/tls13-mlkem-key-exchange`](tests/tls13-mlkem-key-exchange/) | A hand-written TLS 1.3 peer and tlsfuzzer send malformed hybrid and pure ML-KEM key shares to eight implementations, as server and as client |
| [`tests/tls13-hybrid-older-releases`](tests/tls13-hybrid-older-releases/) | The same cases against older releases and the versions that distributions ship |
| [`tests/tls13-mldsa-authentication`](tests/tls13-mldsa-authentication/) | A hand-written TLS 1.3 peer sends one defect at a time in the CertificateVerify or the certificate to seven implementations, as server and as client |
| [`tests/ssh-hybrid-kex`](tests/ssh-hybrid-kex/) | A hand-written SSH peer sends one defect at a time in the hybrid key exchange to ten implementations, as server and as client |
| [`tests/mldsa-signing`](tests/mldsa-signing/) | Runs the Wycheproof ML-DSA signing vectors against C and C++ libraries and implementations in other languages |
| [`tests/slh-dsa`](tests/slh-dsa/) | Runs the NIST ACVP SLH-DSA vectors, and edge cases of our own, against the same kind of set |
| [`tests/wolfssl-mlkem-rejection-secret`](tests/wolfssl-mlkem-rejection-secret/) | Decapsulates the same invalid ciphertext with two keys that differ only in `z`, in released wolfSSL versions |
| [`tests/hqc-mceliece`](tests/hqc-mceliece/) | Differential test of the reference and AVX2 variants of HQC and Classic McEliece in liboqs and PQClean |
| [`tests/arm32`](tests/arm32/) | The Wycheproof vectors on 32-bit ARM builds, cross-compiled and run under emulation |
| [`tests/code-reading`](tests/code-reading/) | The three runs that back the code-reading note: mlkem-native, Botan and NSS |
| [`tests/libgcrypt`](tests/libgcrypt/) | Runs the Wycheproof ML-KEM vectors and ML-DSA verification and signing vectors against libgcrypt 1.11.3, 1.12.2, 1.12.4 and 1.12.5 |

## How this work is done

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs.

We do not ask anyone to take an AI-assisted result on trust. Every claim in this repository is backed by a script that downloads the public sources, builds them and prints the numbers we report, and the logs of our own runs are included.

## How we handle findings

- We test only local builds of open-source code. We do not test other people's systems.
- A security finding is reported to the maintainers first, through the channel their security policy names.
- Conformance or interoperability differences with no security impact may be published directly.
- If a project's policy asks for public reports (for example, for issues that only affect unsupported versions), we follow it.
- We publish what is needed to reproduce a result and nothing aimed at exploiting a deployed system.
- When a defect was found by someone else, we say so and link to the original report.

## Contact

info@ratiolabs.eu

## License

Code in this repository is licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu)
