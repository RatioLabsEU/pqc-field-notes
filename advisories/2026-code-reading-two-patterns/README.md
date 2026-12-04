# Code reading for two patterns: test interfaces and input checks

## Summary

We read the ML-KEM and ML-DSA code of 19 libraries looking for two patterns:

1. **A deterministic interface meant for tests that production code can reach**, and in particular one that treats the parameter sets differently. The starting point is the defect fixed in NSS 3.129: according to its release notes, ML-KEM-1024 accepted an explicit encapsulation seed.
2. **FIPS 203 input checks skipped outside the main interface**: in lower-level interfaces, in when each key is checked, and in bindings to other languages. Our earlier notes ran the Wycheproof vectors through the main interface of each library; this covers what those runs did not touch.

Results:

- Pattern 1: no asymmetry between parameter sets in any of the 19 libraries. One case looked like a closed door left open; the project's public history shows it is intended.
- Pattern 2: in 13 of the 16 ML-KEM libraries, no public path skips the checks. One library skips them in four places; its maintainers already track it. PQClean and the pq-crystals reference code have no checks, by design, as already known.

This is code reading: the code was read, not compiled or run. Three of the libraries were also run with the Wycheproof vectors afterwards; those runs found no discrepancy.

## What we read

Copies cloned without history on 19 November 2026:

| Library | Repository | Commit |
|---|---|---|
| liboqs (0.16.0) | open-quantum-safe/liboqs | `f822b059350a` |
| wolfSSL (5.9.4) | wolfSSL/wolfssl | `f10bbcc7a15e` |
| PQClean | PQClean/PQClean | `0586a824fc0d` |
| mlkem-native | pq-code-package/mlkem-native | `ba17fd668ccc` |
| mldsa-native | pq-code-package/mldsa-native | `187df7a6adc8` |
| kyber (pq-crystals) | pq-crystals/kyber | `3edd5af59919` |
| dilithium (pq-crystals) | pq-crystals/dilithium | `d35ba3fe5449` |
| BoringSSL | google/boringssl | `ce53825f189f` |
| AWS-LC | aws/aws-lc | `784feabf5fe3` |
| OpenSSL (4.2.0-dev) | openssl/openssl | `354f1cf64842` |
| NSS (3.135 Beta) | nss-dev/nss (mirror) | `0f58147eac44` |
| Botan (3.14.1) | randombit/botan | `3a5a820fa54e` |
| Bouncy Castle (1.88-SNAPSHOT) | bcgit/bc-java | `e03fee0be581` |
| CIRCL | cloudflare/circl | `31be93db4772` |
| RustCrypto `ml-kem` (0.3.4) | RustCrypto/KEMs | `b26db85a9b44` |
| RustCrypto `ml-dsa` (0.1.2) | RustCrypto/signatures | `8d3230a53453` |
| SymCrypt (103.13.0) | microsoft/SymCrypt | `286762b7730e` |
| Go (development branch) | golang/go | `32e2dcc099eb` |

The nineteenth library is the one mentioned under pattern 2; we do not name it here. File and line references below are to these commits.

## Pattern 1: deterministic test interface reachable in production

### What we looked for

Whether the deterministic ("internal") functions of ML-KEM and ML-DSA can be reached from the public interface and, above all, whether the parameter sets are treated differently. Almost all real traffic uses one parameter set (ML-KEM-768 in TLS), so the code of the other two runs much less. We sorted each library into one of three cases:

- **(a)** public on purpose and documented as such (not a finding);
- **(b)** not reachable from outside;
- **(c)** an asymmetry, or a path that the documentation says is closed and the code leaves open.

### Result

No asymmetry between parameter sets in the 19 libraries. In all of them, an explicit seed is treated the same way in ML-KEM-512, -768 and -1024 and in ML-DSA-44, -65 and -87, or it cannot be passed in any of them.

| Library | Case | Note |
|---|---|---|
| NSS 3.135 Beta | (b) encapsulation; (a) key from a seed | Carries the 3.129 fix: `valid_enc_seed` (`lib/freebl/kyber.c:161-179`) rejects the seed in the three production parameter sets; softoken always passes `NULL` (`lib/softoken/kem.c:294`); regression test in `gtests/freebl_gtest/kyber_unittest.cc:161-168` |
| BoringSSL | (a) | `EVP_KEM_encap_external_entropy_for_testing`, documented as for testing only |
| AWS-LC | (a) | Header `experimental/kem_deterministic_api.h`; it does not say "testing only" |
| OpenSSL 4.2.0-dev | (a) | Parameter `ikme`; documented as for testing; the FIPS provider marks it as not approved |
| liboqs 0.16.0 | (a) | `OQS_KEM_encaps_derand`, public API, without a testing notice |
| wolfSSL 5.9.4 | (a) | `wc_MlKemKey_EncapsulateWithRandom` |
| SymCrypt 103.13.0 | (b) shared module; (a) static library | Not exported from the shared module |
| Go (development branch) | (a) | Package `crypto/mlkem/mlkemtest`, which refuses FIPS mode |
| CIRCL | (a) | `EncapsulateDeterministically`, documented |
| Bouncy Castle 1.88-SNAPSHOT | (a) | `internal*` methods, public and exported, without a notice |
| Botan 3.14.1 | (b) | Only by injecting one's own random generator, which is the library's design |
| mlkem-native, mldsa-native | (a) | `enc_derand`, `signature_internal`, documented |
| PQClean | (b) | Not in `api.h` |
| kyber (pq-crystals) | (a) | It is the reference API |
| dilithium (pq-crystals) | (b) | Not in `api.h` |
| RustCrypto `ml-dsa` 0.1.2 | (a) | `sign_internal` re-exported; the maintainers have a TODO to put it behind a feature |
| RustCrypto `ml-kem` 0.3.4 | (a) | Looked like (c); see below |
| The nineteenth library | (a) | The API asks the caller for the randomness, by design |

### The case that looked like (c): RustCrypto `ml-kem` 0.3.4

- **What the documentation says** (`KEMs/ml-kem/README.md:40`): the `hazmat` feature enables `EncapsulationKey::encapsulate_deterministic`, for testing, and should not be enabled without knowing what one is doing.
- **What the code does** (`KEMs/ml-kem/src/encapsulation_key.rs:43-45`): `pub fn encapsulate_deterministic(&self, m: &B32)` has no `#[cfg]`. The only thing that depends on `hazmat` is `#[cfg_attr(not(feature = "hazmat"), doc(hidden))]`, which only hides the function from the documentation. In `Cargo.toml:23` the feature is empty (`hazmat = []`).
- **Consequence:** with the default features, encapsulation with a chosen `m` can be called, the same way in the three parameter sets. It is not an asymmetry like the NSS one.
- **History:** the function came in with PR 183 of `RustCrypto/KEMs` (23 January 2026, "x-wing: add deterministic encapsulation"), already with that attribute: from the first day the feature only decides whether it appears in the documentation. A maintainer reviewed the PR, and the stated intent is that it is needed for the HPKE and X-Wing vector tests. Today's main branch and the version published on crates.io (0.3.4) are the same as our copy. There is no open issue about it.
- **Classification:** (a). Public deterministic encapsulation is normal in almost every library in the table. The only inaccuracy is the README sentence, which describes the feature as enabling the function.

## Pattern 2: FIPS 203 input checks outside the main interface

### What FIPS 203 asks

- Encapsulation key: correct length and modulus check (decoding and re-encoding the 12-bit coefficients must give the same bytes).
- Decapsulation key: correct length and hash check (the hash of the embedded public key must match the stored one).
- Ciphertext: correct length.

For each library we looked at whether the checks exist and when they are made (on import of the key, on use, or never), and whether some path (a vector variant, a lower-level interface, a binding to another language) skips them.

### Result

| Library | Encapsulation key (modulus) | Decapsulation key (hash) | Public paths that skip a check |
|---|---|---|---|
| mlkem-native | On use (`mlkem/src/kem.c:331`) | On use (`:422`) | None |
| liboqs 0.16.0 | On use (copy of mlkem-native) | On use | None in the repository. The GPU back ends (cuPQC, ICICLE) are a build option, off by default, and their code is not in the repository |
| AWS-LC | On use; on import, length only | On use | None |
| BoringSSL | On import | Private key only from a seed (allowed) | None |
| Botan 3.14.1 | On import | On import, with a consistency test of the key pair | None. Also run with the vectors (below) |
| Bouncy Castle | When the object is built | When the object is built | None |
| CIRCL | On import | On import | None |
| Go | On import | Only from a seed (allowed) | None |
| RustCrypto `ml-kem` | On import | On import (`from_expanded`, deprecated) | None. The expanded key exists in this version and was not tested with vectors |
| NSS | On use | On use | None. Also run with the vectors (below) |
| OpenSSL | On import | On import | None |
| SymCrypt | On import | On import | None found by reading; its "no validation" options only remove the self-test |
| wolfSSL 5.9.4 | On import | On import | None in software |
| PQClean, pq-crystals reference | Not present | Not present | All, by design (already known) |

One library skips them in four places; its maintainers already track it.

### Also run with the vectors

mlkem-native (stand-alone), Botan and NSS had only been read. We ran all the Wycheproof ML-KEM files (C2SP/wycheproof at `65ca494727a5`, four files per parameter set: the three used before plus `mlkem_NNN_keygen_seed_test.json`) through them on an x86-64 machine: 570, 575 and 580 vectors for ML-KEM-512, -768 and -1024. We first ran these tests on 25 November 2026; the logs in [`tests/code-reading/results`](../../tests/code-reading/results/) are from a complete second run on 29 November 2026, with the scripts as published here and the same commits. Every result was the same.

| Library and variants | Commit | Discrepancies |
|---|---|---|
| mlkem-native, C and native AVX2 | `ba17fd668ccc` | **0** in the three parameter sets |
| Botan, portable, AVX2, and AVX2 disabled through CPUID | `3a5a820fa54e` (3.14.1) | **0** in the three parameter sets |
| NSS through PKCS#11 (`PK11_*`) | `0f58147eac44` (3.135 Beta) | **0** in the three parameter sets |
| NSS through freebl (`Kyber_*`, internal) | the same | **0** in the three parameter sets |

- Each variant also passed a negative control (7 vectors per parameter set with the expected result inverted): exactly those 7 discrepancies came out every time.
- We checked that the AVX2 code runs with a breakpoint at `ntt_avx2_asm` (mlkem-native) and at `Kyber_AVX2::ntt` (Botan).

## Limits

- Except for the three runs above, everything here is code reading. Nothing was compiled for pattern 1.
- In mlkem-native, 64 invalid vectors per parameter set have the wrong length, and its fixed-size interface does not accept them: the adapter rejects them, not the library.
- NSS through PKCS#11 cannot fix the encapsulation randomness, so for the 133 valid encapsulation vectors per parameter set we only checked that it accepts the key. The ciphertext and the secret were compared through freebl.
- Not run: the `hpke_mlkem*` Wycheproof files, and mlkem-native's ARM and RISC-V back ends.
- Not determined by reading:
  - what the liboqs GPU back ends validate (third-party code, outside the repository);
  - RustCrypto's expanded decapsulation key (`from_expanded`), not tested;
  - wolfSSL's AVX2 and AVX-512 decoding variants, not read one by one;
  - which internal symbols stay visible in the shared libraries of BoringSSL, AWS-LC and liboqs (that would need a build);
  - whether Bouncy Castle considers its `internal*` methods part of its public interface;
  - how the NSS code looked before the 3.129 fix (the copies have no history).
- We did not re-read, in the text of FIPS 203, when the standard allows a check to be skipped (for a key of one's own or from a trusted source).

## How to reproduce

The reading can be repeated on the commits above; the file and line references point to them. The three runs are in [`tests/code-reading`](../../tests/code-reading/), with one directory per library; its README lists the requirements.

## Method

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs.
