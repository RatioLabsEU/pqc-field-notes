# ML-DSA signing and SLH-DSA: no discrepancy with the public vectors

Two implementations that we also tested were held back while earlier reports to their maintainers were in coordinated disclosure. The updates below add them.

**Update, 16 December 2026.** libgcrypt, held back until now for the same reason, is in the table on expanded private keys. Its signing results and tests are in [its own note](../2026-libgcrypt-mldsa-mlkem/).

**Update, 22 December 2026.** `Waher.Security.PQC` (NuGet), the other implementation held back, is in the table on expanded private keys. Its signatures match the expected ones in versions 1.2.0 and 1.3.0, with the message and with an external `mu`; the results are in `tests/mldsa-signing/results/nuget-waher.log`.

## Summary

Our earlier notes tested ML-DSA verification only. Here we ran the Wycheproof ML-DSA signing vectors and the NIST ACVP SLH-DSA vectors (FIPS 205) against libraries in C and C++ and implementations in other languages, through their public interfaces.

No implementation produced a valid signature that differs from the expected one. With the NIST SLH-DSA vectors, no implementation accepted an invalid vector or rejected a valid one.

Where the implementations differ is in whether an expanded ML-DSA private key is checked when it is imported. FIPS 204 does not require that check, so this is not a conformance failure; the table below records who does it. We also describe one legitimate edge case that `gmsm` refuses in SLH-DSA, as it already does in ML-DSA, and a few minor observations.

## What we ran

| Part | Vectors | Implementations |
|---|---|---|
| ML-DSA signing, C and C++ | Wycheproof (C2SP/wycheproof at `65ca494727a5`), `mldsa_NN_sign_seed_test.json` and `mldsa_NN_sign_noseed_test.json`: 159 / 183 / 165 vectors for ML-DSA-44 / -65 / -87 | wolfSSL (development branch at `511ea63482eb`, three processor modes), OpenSSL `354f1cf64842`, BoringSSL `12cb59022ae9`, AWS-LC `784feabf5fe3`, SymCrypt `286762b7730e`, liboqs 0.16.0, Botan `3a5a820fa54e`, leancrypto 1.9.1 |
| ML-DSA signing, other languages | The same | Go `crypto/mldsa` (Go 1.27.3), CIRCL `31be93db4772`, Bouncy Castle Java 1.87 and C# 2.7.0 / 2.8.0-beta.349, OpenJDK 24 to 27, RustCrypto `ml-dsa` 0.1.2, libcrux 0.0.12, Zig 0.16.0, 0.17.1 and 0.18.0-dev, `@noble/post-quantum` 0.7.1, `noqtis` 0.2.2, `@theqrl/mldsa87` 2.2.0, `dilithium-py` 1.5.1, `pqcrypto` 1.0.0 (PyPI), `tink-go` v2.9.0, `gmsm` v0.45.4, `cryptoxide` 0.6.7, `purecrypto` 0.10.6, `macula-mldsa` 0.3.0, SwiftDilithium 3.6.0, `paragonie/pqcrypto_compat` 0.3.4, `pqcrypto` 0.4.4 (Dart), `Waher.Security.PQC` 1.2.0 and 1.3.0 |
| SLH-DSA, C and C++ | NIST ACVP (usnistgov/ACVP-Server at `975de31eb83d`): 120 keyGen, 624 sigGen and 504 sigVer vectors over the 12 parameter sets; 15 edge cases of our own per parameter set | SPHINCS+ reference code (branch `bas/fips205` at `ef36d20ff358`), OpenSSL, BoringSSL, wolfSSL (three processor modes), liboqs 0.16.0, Botan, leancrypto 1.9.1, at the commits above |
| SLH-DSA, other languages | The same NIST files (at `a7f283cdc87d`, where they are unchanged); 11 edge cases of our own per parameter set | Bouncy Castle Java 1.87 and C# 2.7.0, CIRCL v1.6.5, `gmsm` v0.45.4, `go-slh-dsa` v0.1.0 (Trail of Bits), RustCrypto `slh-dsa` 0.1.0 and 0.2.0-rc.5, `fips205` 0.5.0, `purecrypto` 0.10.6, `@noble/post-quantum` 0.7.1, `SLH-DSA` 0.2.5 and `pqcrypto` 1.0.0 (PyPI), `pqcrypto` 0.4.4 (Dart), SwiftSPHINCS 3.5.0 |

Wycheproof has no SLH-DSA vectors. The NIST vectors are known-answer tests with few edge cases, so we added cases of our own: contexts of 255 and 256 bytes, an empty message, an empty context, signatures one byte short or long, and public keys of the wrong length. **These cases are ours, not NIST's**, and the code and the logs label them as such (`OWN`, `own`).

AWS-LC and SymCrypt have no SLH-DSA. Neither do Go's standard library (1.27.3), the JDK (25) or Zig's standard library.

## Result

- **ML-DSA.** No deterministic signature differs from the expected one, in any implementation or processor mode. Where a library signs only with its own randomness, every signature it produced verifies with the vector's public key. Every signature made by the C libraries was also verified again with OpenSSL.
- **SLH-DSA, NIST vectors.** In every implementation: no invalid vector accepted, no valid vector rejected, no key or signature different from the expected one.
- **SLH-DSA, our own cases.** The implementations in other languages that sign deterministically all produce the same signature for each case. In C, every library that signs deterministically matches the reference code, and BoringSSL's randomized signatures verify. The only refusals of a valid case are those of `gmsm`, described below.
- **The 256-byte context** is refused, in ML-DSA and in SLH-DSA, by every implementation whose interface can be given one.

## Who validates an expanded ML-DSA private key on import

For each parameter set, Wycheproof includes two expanded private keys in which one coefficient of s1 or s2 is −5, outside the allowed range (`InvalidPrivateKey`), and expects them to be rejected. Their public key and `tr` are consistent with the rest of the key, so only a range check finds them.

| Behaviour | Implementations |
|---|---|
| Rejects the key | wolfSSL, OpenSSL, AWS-LC, SymCrypt, Botan, `@noble/post-quantum` 0.7.1, `noqtis`, `@theqrl/mldsa87`, `gmsm`, `cryptoxide`, `purecrypto`, RustCrypto `ml-dsa` (its import function, marked deprecated, panics), Zig 0.18.0-dev |
| Signs with it | liboqs 0.16.0, leancrypto 1.9.1, libgcrypt 1.12.5, CIRCL, Bouncy Castle Java 1.87 and C# 2.7.0 / 2.8.0-beta.349, OpenJDK 24 to 27, libcrux 0.0.12, Zig 0.16.0 and 0.17.1, `dilithium-py`, `pqcrypto` (PyPI), `macula-mldsa`, SwiftDilithium, `pqcrypto` (Dart), `Waher.Security.PQC` 1.2.0 and 1.3.0 |
| No interface to import an expanded key | BoringSSL, Go `crypto/mldsa`, `tink-go`, `paragonie/pqcrypto_compat` |

**FIPS 204 does not require this check.** Section 7.2 notes that malformed inputs can make skDecode return values outside the correct range, and concludes that "skDecode should only be run on inputs that come from trusted sources". That is a "should", addressed to the caller. Signing with such a key is therefore not a conformance failure.

Several projects made this choice deliberately and say so. CIRCL, libcrux and mldsa-native (the ML-DSA code in liboqs 0.16.0) skip these vectors in their own Wycheproof tests and explain why.

Two of the C libraries that sign with these keys, liboqs and leancrypto, produce the same signature byte for byte in both of their builds, and the signature verifies with OpenSSL.

## `gmsm`: SLH-DSA refuses the empty message

`gmsm` v0.45.4 (the same code as its main branch at `ac9738fb4c1c`) refuses to sign an empty message, and returns false when verifying a signature of one, in all 12 parameter sets. In `slhdsa/dsa.go`, `SignMessage` returns `slhdsa: empty message` and `VerifyWithOptions` returns false. FIPS 205 (algorithms 22 and 24) sets no minimum length for the message.

The NIST vectors contain no empty message, so this shows only in our own cases: two per parameter set, with and without a context. A CIRCL signature of the empty message, which CIRCL verifies, is also rejected by `gmsm` in all 12 sets.

This is the same pattern as `gmsm`'s ML-DSA ([issue 680](https://github.com/emmansun/gmsm/issues/680)). It reappears in the ML-DSA signing vectors: three valid vectors per parameter set, all with an empty message, are refused.

**Update, 4 December 2026.** Fixed in `gmsm` v0.45.5 (commit `7990363c43a5`), in SLH-DSA and in ML-DSA. We ran `go-gmsm` and `go-cross` again with v0.45.5 on 4 December: our 11 cases pass in all 12 parameter sets, and the CIRCL signature of the empty message verifies. The logs in `results/` are those of v0.45.4.

## Minor observations

- **`pqcrypto` 0.4.4 (Dart)** accepts an ML-DSA private key that is one byte too long (Wycheproof "long private key") and returns a signature. We saw this in the results and did not read the code.
- **`go-slh-dsa` v0.1.0 (Trail of Bits).** The documentation of `SLHSign` says that with `rand = nil` it signs deterministically. The code calls `rand.Read` without checking, and the call panics with a nil pointer dereference. This is a documentation or interface issue, not a conformance one.
- **wolfSSL, leancrypto and `@noble/post-quantum`** refuse HashSLH-DSA with a pre-hash function weaker than the security category of the parameter set. This is their own policy. The NIST vectors include those combinations, and we count them as "no interface (policy)".
- **RustCrypto `slh-dsa` 0.1.0** did not build in our first attempt, with its dependencies resolved from scratch: Cargo picked `signature` 2.3.0-pre.7, which changed `try_sign_with_rng`. Our test pins 2.3.0-pre.4, the version 0.1.0 was published with, so the published log does not show that failure; the comment in `rust/Cargo.toml` records it.
- **`pqcrypto` 1.0.0 (PyPI)** refuses to sign with a 255-byte context (three valid vectors per parameter set), just as it refuses to verify with one. This was reported on 27 October 2026 in [backbone-hq/pqcrypto-rust#1](https://github.com/backbone-hq/pqcrypto-rust/issues/1), before we ran our tests. We mention it only because it appears in our results; the finding is not ours.

## How to reproduce

Each directory has a `run.sh` that downloads the vectors and the software, builds it and prints the tables, and a `results/` directory with the logs of our runs. The README of each directory says how those logs relate to the published code.

| Directory | Covers |
|---|---|
| [`tests/mldsa-signing`](../../tests/mldsa-signing/) | ML-DSA signing, all the implementations above |
| [`tests/slh-dsa`](../../tests/slh-dsa/) | SLH-DSA, all the implementations above |

## Limits

- Everything ran on x86-64. We did not repeat the signing tests with the processor masks of OpenSSL, AWS-LC and BoringSSL, or on other architectures.
- Where a library signs only with its own randomness (BoringSSL, AWS-LC, `tink-go`, `pqcrypto` from PyPI, the Swift packages and some others), its signatures cannot be compared byte for byte. We checked that they verify.
- In liboqs, deterministic SLH-DSA signing was emulated by supplying the randomness through its public interface.
- SLH-DSA signing with the "s" parameter sets, which is slow, was run in full except for wolfSSL's modes without AVX-512 or AVX2, which signed with the 128s sets only, and BoringSSL, which has a single "s" set. `@noble/post-quantum`, `SLH-DSA` (PyPI) and SwiftSPHINCS signed a sample of six vectors per "s" set, and `pqcrypto` (Dart) one.
- Botan has no interface for an SLH-DSA context string (its source carries "TODO: add API for context"), so only the vectors with an empty context were run: 12 of 504 in verification.
- The development branches of leancrypto, liboqs, Bouncy Castle and OpenJDK were only read, not run.
- Not tested: smaller SLH-DSA packages in the package registries, bc-fips, the SLH-DSA of `tink-go`, and earlier versions.

## Method

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
