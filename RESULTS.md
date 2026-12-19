# Results

The results of PQC Field Notes and their state on one date. Minor observations are only in the notes. **State as of 19 December 2026.** Later releases are not followed here.

30 entries: 15 fixed, 3 fixed and waiting for a release, 6 open, 3 in archived packages, 3 only recorded.

**State:** *Fixed*, a release or the main branch of a project without releases has the fix. *Fixed, not released*, it is in the repository. *Open*, the latest release still has it. *Archived*, there will be no more releases. *Recorded*, a difference that we only write down. **Checked:** *run*, with our tests; *read*, in the release or its code, without running it; *note*, as the note says.

Those we found are conformance or interoperability differences, and none of them discloses a key. The column "Whose finding" says when a defect was found by someone else. The detail, the versions and the scripts are in each note.

### Libraries

| Software | What was seen | Whose finding | State | Checked | Detail |
|---|---|---|---|---|---|
| liboqs 0.12.0 to 0.15.0 | ML-DSA, AVX2 verifier: accepts signatures whose `z` is out of bounds and rejects one class of valid ones | Upstream defect found by Eric Biggers; the copies, by us | Fixed in 0.16.0, before we looked | run | [AVX2 verifier](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mldsa-avx2-verifier) |
| PQClean; `pqcrypto-mldsa` 0.1.2 (Rust) | The same AVX2 verifier | The same | Archived, no fix. RUSTSEC-2026-0586 covers the crate | note | [AVX2 verifier](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mldsa-avx2-verifier) |
| `oqs` 0.11.0 (Rust) | The same AVX2 verifier, in the liboqs that it bundles | The same | Open: 0.11.0 is the latest release | read | [AVX2 verifier](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mldsa-avx2-verifier) |
| `pqcrypto-dilithium` 0.5.0 (Rust) | The same AVX2 verifier, in a version of the scheme from before the standard | The same | Archived, no fix. RUSTSEC-2026-0593 | note | [AVX2 verifier](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mldsa-avx2-verifier) |
| liboqs 0.12.0 | ML-KEM: neither of the two key checks of FIPS 203 | Ours | Fixed in 0.13.0, before we looked | run | [Input checks](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mlkem-input-validation) |
| `pqcrypto-mlkem` 0.1.1 (Rust) | ML-KEM: neither of the two key checks | Ours | Archived, no fix. RUSTSEC-2026-0585 | note | [Input checks](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mlkem-input-validation) |
| `@noble/post-quantum` before 0.6.0 (npm) | ML-KEM: the check of the public key is in the source and cannot fail | Ours, in releases already superseded | Fixed in 0.6.0, before we looked | run | [noble](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-noble-mlkem-modulus-check) |
| `mlkem` before 2.7.2 (npm) | ML-KEM: the hash inside the private key is not checked | Ours | Fixed in 3.0.0 and 2.7.2 | run | [mlkem](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mlkem-npm-dk-hash-check) |
| libgcrypt before 1.12.5 | ML-DSA refuses the empty context; ML-KEM does not check keys | Ours; the empty context was already fixed on its main branch | Fixed in 1.12.5. An empty ML-DSA message still needs another interface | run | [libgcrypt](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-libgcrypt-mldsa-mlkem) |
| libsodium 1.0.22 | ML-KEM-768: the hash inside the private key is not checked | Ours | Open: 1.0.22 is the latest release | note | [Packages](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| libsodium 1.0.22 | ML-KEM-768: one value of a decrypted coefficient is rounded to the wrong bit | Ours; fixed the day after by its maintainer, whom we had not told | Fixed in the repository on 5 December; not in a release | run | [Family E11](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors/e11) |
| Zig standard library, 0.16.0 to 0.17.1 | ML-KEM: the hash inside the private key is not checked | Ours | Open: 0.17.1 is the latest release | read | [Zig](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-zig-mlkem-dk-hash-check) |
| `cipherlib` 0.7.2 (Dart) | ML-KEM: the hash inside the private key is not checked | Documented in its own source | Fixed in 0.10.0 | read | [Packages](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| `@umbra-privacy/quick-mlkem768` 0.1.1 (npm) | ML-KEM: the hash inside the private key is not checked | Ours | Open: 0.1.1 is the latest release | read | [Packages](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| `keeper-mlkem` 1.0.2 (PyPI) | ML-KEM: the check of the public key is in the source and cannot fail | Ours | Open: 1.0.2 is the latest release | read | [Packages](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| Nettle, development branch | ML-KEM: the functions could not refuse a key | Ours | Checks merged on 16 December 2026 | read | [Packages](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| `gmsm` 0.45.4 (Go) | ML-DSA and SLH-DSA refuse the empty message | Ours | Fixed in 0.45.5 | run | [Packages](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| `gmsm` 0.45.4 (Go) | ML-KEM on PowerPC uses an instruction that the documented processor lacks | Ours | Closed by its maintainer with 0.45.5 | note | [Packages](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| wolfSSL 5.8.0 and 5.8.2, `--enable-intelasm` | ML-KEM: the value returned for a bad ciphertext does not depend on the secret key | wolfSSL's own, fixed a year before we looked | Fixed in 5.8.4 | run | [Rejection secret](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-wolfssl-mlkem-rejection-secret) |
| libbitcoinpqc | SLH-DSA that does not interoperate with FIPS 205 | Ours | Fixed on its main branch, 27 November 2026 | run | [SLH-DSA](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-slhdsa-interoperability) |
| PQMagic | SLH-DSA without the context prefix of FIPS 205 | Ours | Fixed on its main branch, 30 November 2026 | run | [SLH-DSA](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-slhdsa-interoperability) |
| wolfSSL, liboqs and the XMSS reference code | XMSS: accept a signature whose index is out of range, which only the holder of the private key can make | Ours | Recorded; no security effect seen | note | [Family E15](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors/e15) |

### Protocols

| Software | What was seen | Whose finding | State | Checked | Detail |
|---|---|---|---|---|---|
| Dropbear 2026.94, SSH server | Does not check the client's ML-KEM key, which RFC 10042 requires | Ours | Fixed in 2026.95 | read | [SSH](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-ssh-hybrid-kex-conformance) |
| Erlang/OTP 29.1.3, SSH | Wrong reason code for a hybrid message of the wrong length | Already fixed upstream when we ran it | Fixed in 29.2 | read | [SSH](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-ssh-hybrid-kex-conformance) |
| Seven other SSH implementations | Abort on every defect, without the disconnect message that RFC 10042 asks for | Ours; they do the same with the classical methods | Recorded | note | [SSH](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-ssh-hybrid-kex-conformance) |
| OpenSSL, TLS 1.3 client | Aborts with `internal_error` where RFC 10024 requires `illegal_parameter` | Added by us to an existing issue, 25781 | Open in every version run, up to 4.1.1 | run | [TLS 1.3](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-tls13-mlkem-key-exchange-conformance) |
| BoringSSL, TLS 1.3 client | The same wrong alert, also with the classical groups | Ours | Recorded | note | [TLS 1.3](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-tls13-mlkem-key-exchange-conformance) |
| OpenSSL 3.5.0, TLS 1.3 server | Wrong alert for an all-zero X25519 value | Already fixed when we ran it | Fixed in 3.5.1 | run | [Older releases](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-tls13-hybrid-older-releases) |
| wolfSSL 5.8.0 to 5.9.0, TLS 1.3 | Goes on with an elliptic-curve point that is not on the curve; 5.8.x also skips the check of the ML-KEM key | wolfSSL's own, already fixed when we ran it | Fixed in 5.9.1 and 5.9.0 | run | [Older releases](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-tls13-hybrid-older-releases) |
| wolfSSL up to 5.9.4, TLS 1.3 | Rejects a malformed ML-KEM share without sending an alert | Already fixed on its development branch | Fixed on the development branch; 5.9.4 is the latest release | read | [Older releases](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-tls13-hybrid-older-releases) |

## What was run and found nothing

| What was run | With what, and what it showed | Detail |
|---|---|---|
| The current code of 13 major libraries | Wycheproof vectors for ML-KEM and ML-DSA verification, on x86-64 and with instruction sets turned off. PQClean, only its portable code | [Processor paths](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-processor-paths) |
| 20 of 30 other implementations | The same vectors: OpenJDK, the Linux kernel verifier, leancrypto, strongSwan and packages in Rust, Go, Python, Dart, .NET, npm, Swift and PHP | [Packages](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |
| 64-bit ARM, RISC-V and s390x | The same vectors on each processor-specific path, under emulation | [Processor paths](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-processor-paths) |
| 32-bit ARM | Eight implementations, under emulation: nothing specific to 32 bits | [32-bit ARM](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-arm32) |
| ML-DSA signing | Wycheproof signing vectors: no valid signature different from the expected one | [Signing and SLH-DSA](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mldsa-signing-and-slhdsa) |
| SLH-DSA | NIST ACVP vectors: no invalid vector accepted and no valid one rejected | [Signing and SLH-DSA](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-mldsa-signing-and-slhdsa) |
| HQC and Classic McEliece | The AVX2 variant against the reference one, with altered ciphertexts and keys | [HQC and McEliece](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-hqc-mceliece-avx2-vs-reference) |
| 19 libraries, by reading the code | A test-only deterministic interface that treats one parameter set differently: none | [Code reading](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-code-reading-two-patterns) |
| Eight TLS 1.3 servers | Malformed hybrid and pure ML-KEM shares, in their current versions: all conform | [TLS 1.3](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-tls13-mlkem-key-exchange-conformance) |
| Five of our 13 vector families | Decompose, pre-hash, composite ML-DSA, X-Wing and the domain separation of ML-DSA: no defect that was not already public | [Vectors](https://github.com/RatioLabsEU/pqc-edge-vectors) |

## Defects of others that our tests or vectors also detect

| Software | What was seen | State | Detail |
|---|---|---|---|
| wolfSSL before 5.9.4 | ML-KEM: rounding of the message, in the x86-64 and ARM64 assembly | Fixed in 5.9.4 | [Family E11](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors/e11) |
| wolfSSL up to 5.9.1 | ML-KEM-1024: decompression of the ciphertext | Fixed in 5.9.2 | [Family E12](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors/e12) |
| Bouncy Castle 1.79 to 1.85 | LMS: accepts a signature whose type is not that of the key | Fixed in the new classes of 1.86 | [Family E9](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors/e9) |
| Bouncy Castle 1.87 | XMSS: rejects valid signatures of the 192-bit sets | Fixed in its repository | [Family E15](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors/e15) |
| `pyhsslms` 2.0.0 | LMS: accepts 64 invalid vectors | Fixed in 2.0.1 | [Family E9](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors/e9) |
| `pqcrypto` 1.0.0 (PyPI) | ML-DSA: rejects contexts of 254 and 255 bytes | Open: 1.0.0 is the latest release. Reported by someone else | [Packages](https://github.com/RatioLabsEU/pqc-field-notes/tree/main/advisories/2026-own-implementations) |

## Since the notes were written

Dropbear 2026.95 and Erlang/OTP 29.2 have the fixes for SSH, `cipherlib` 0.10.0 checks the private key, and Nettle has merged the key checks. Each note has an update line with its date.

A report that is held until its maintainers answer or release a fix is not in this table.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
