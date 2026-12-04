# Part 2 · Do TLS and SSH reject bad post-quantum keys?

Published on 4 December 2026.

- Article: https://ratiolabs.eu/research/pqc-field-notes-part-2/
- Also on Medium: https://medium.com/@ratiolabsEU/do-tls-and-ssh-reject-bad-post-quantum-keys-295d79533ba2

This page lists the notes and tests behind that article. They live in [`advisories/`](../../advisories/) and [`tests/`](../../tests/) at the root of the repository, together with those of the other articles, and their addresses do not change.

## Notes

| Note | Tests |
|---|---|
| [ML-KEM: `mlkem` (npm) before 2.7.2 did not check the hash inside the decapsulation key](../../advisories/2026-mlkem-npm-dk-hash-check/) | [`mlkem-npm-dk-hash-check`](../../tests/mlkem-npm-dk-hash-check/) |
| [SLH-DSA: libbitcoinpqc and PQMagic do not interoperate with FIPS 205 implementations](../../advisories/2026-slhdsa-interoperability/) | [`slhdsa-interoperability`](../../tests/slhdsa-interoperability/) |
| [ML-DSA signing and SLH-DSA: no discrepancy with the public vectors](../../advisories/2026-mldsa-signing-and-slhdsa/) | [`mldsa-signing`](../../tests/mldsa-signing/), [`slh-dsa`](../../tests/slh-dsa/) |
| [ML-KEM: in wolfSSL 5.8.0 and 5.8.2 built with `--enable-intelasm`, the rejection secret does not depend on the key](../../advisories/2026-wolfssl-mlkem-rejection-secret/) | [`wolfssl-mlkem-rejection-secret`](../../tests/wolfssl-mlkem-rejection-secret/) |
| [HQC and Classic McEliece: AVX2 against reference](../../advisories/2026-hqc-mceliece-avx2-vs-reference/) | [`hqc-mceliece`](../../tests/hqc-mceliece/) |
| [32-bit ARM: the same vectors under emulation](../../advisories/2026-arm32/) | [`arm32`](../../tests/arm32/) |
| [Code reading for two patterns: test interfaces and input checks](../../advisories/2026-code-reading-two-patterns/) | [`code-reading`](../../tests/code-reading/) |
| [ML-KEM key exchange in TLS 1.3: hybrid and pure groups in eight implementations](../../advisories/2026-tls13-mlkem-key-exchange-conformance/) | [`tls13-mlkem-key-exchange`](../../tests/tls13-mlkem-key-exchange/) |
| [Hybrid ML-KEM in TLS 1.3: the releases that are actually installed](../../advisories/2026-tls13-hybrid-older-releases/) | [`tls13-hybrid-older-releases`](../../tests/tls13-hybrid-older-releases/) |
| [SSH hybrid post-quantum key exchange (RFC 10042): conformance of ten implementations](../../advisories/2026-ssh-hybrid-kex-conformance/) | [`ssh-hybrid-kex`](../../tests/ssh-hybrid-kex/) |

The first two were published in late November 2026, when their maintainers were told, and are described for the first time in this article.

## Notes from part 1 updated with this article

- [ML-DSA: an unfixed AVX2 verifier](../../advisories/2026-mldsa-avx2-verifier/): `pqcrypto-dilithium` added (RUSTSEC-2026-0593).
- [ML-KEM and ML-DSA outside the large C libraries](../../advisories/2026-own-implementations/): `gmsm` fixed its two items in v0.45.5.

## Running the tests

Each directory under `tests/` holds the scripts that download the public sources and vectors, build them and print the tables: a `run.sh` in most of them, or the scripts named in the directory's `README.md`. Where we kept the output of our own run, it is in the directory's `results/`.
