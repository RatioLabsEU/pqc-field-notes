# Part 1 · Does your post-quantum library follow the standard? We ran the public test vectors

Published on 21 November 2026.

- Article: https://ratiolabs.eu/research/pqc-field-notes-part-1/
- Also on Medium: https://medium.com/@ratiolabsEU/does-your-post-quantum-library-follow-the-standard-we-ran-the-public-test-vectors-98e3f4a31a9a

This page lists the notes and tests behind that article. They live in [`advisories/`](../../advisories/) and [`tests/`](../../tests/) at the root of the repository, together with those of the other articles, and their addresses do not change.

## Notes

| Note | Tests |
|---|---|
| [ML-DSA: an unfixed AVX2 verifier in liboqs 0.12–0.15, PQClean and three Rust crates](../../advisories/2026-mldsa-avx2-verifier/) | [`mldsa-avx2-verifier`](../../tests/mldsa-avx2-verifier/) |
| [ML-KEM: keys that should be rejected are accepted by liboqs 0.12.0 and pqcrypto-mlkem 0.1.1](../../advisories/2026-mlkem-input-validation/) | [`mlkem-input-validation`](../../tests/mlkem-input-validation/) |
| [Processor-specific code paths: same vectors, every variant](../../advisories/2026-processor-paths/) | [`major-libraries`](../../tests/major-libraries/), [`processor-paths`](../../tests/processor-paths/) |
| [ML-KEM and ML-DSA outside the large C libraries: 30 implementations](../../advisories/2026-own-implementations/) | [`openjdk`](../../tests/openjdk/), [`zig-std`](../../tests/zig-std/), [`c-libraries`](../../tests/c-libraries/), [`rust-go`](../../tests/rust-go/), [`python`](../../tests/python/), [`small-packages`](../../tests/small-packages/), [`other-architectures`](../../tests/other-architectures/) |
| [Zig standard library: ML-KEM decapsulation key import skips the hash check](../../advisories/2026-zig-mlkem-dk-hash-check/) | [`zig-std`](../../tests/zig-std/) |
| [ML-KEM: encapsulation keys that should be rejected are accepted by @noble/post-quantum before 0.6.0](../../advisories/2026-noble-mlkem-modulus-check/) | [`noble-mlkem-modulus-check`](../../tests/noble-mlkem-modulus-check/) |

## Running the tests

Each directory under `tests/` holds the scripts that download the public sources and vectors, build them and print the tables: a `run.sh` in most of them, or the scripts named in the directory's `README.md`. Where we kept the output of our own run, it is in the directory's `results/`.

## Later changes

Notes are updated in place when something changes after publication (a fix, a new affected package, a correction of ours). Each update is dated inside the note. Two of the notes above were updated with [part 2](../part-2/).
