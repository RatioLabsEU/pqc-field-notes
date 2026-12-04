# HQC and Classic McEliece: AVX2 against reference

## Summary

The AVX2 ML-DSA verifier defect described in `2026-mldsa-avx2-verifier` lived in optimised code that the reference version did not share. We applied the same comparison to HQC and Classic McEliece: the AVX2 variant against the reference variant, on the official vectors and on edge cases.

We found no discrepancy. The two variants agree on the official vectors, byte for byte with the same randomness, when one decapsulates what the other encapsulated, and with ciphertexts and public keys that have one bit flipped.

## What we ran

| Scheme | Parameter sets | Source and commit | Official vectors | Iterations | Discrepancies |
|---|---|---|---|---|---|
| HQC v5.1.0 | HQC-1, HQC-3, HQC-5 | liboqs, main branch `3ad27a398f00` | 1 and 100 per set, in both variants | 1,000 per set | 0 |
| HQC (2023 submission) | hqc-128, -192, -256 | PQClean `0586a824fc0d` | 1 per set, "clean" variant only | none (no AVX2 variant) | not applicable |
| Classic McEliece | all ten (348864 to 8192128, with and without `f`) | liboqs `3ad27a398f00` | 1 and 10 per set, in both variants | 40 per set | 0 |
| Classic McEliece | all ten | PQClean `0586a824fc0d` | 1 and 10 per set, in both variants | 40 per set | 0 |

We first ran these tests on 25 November 2026. The logs in [`tests/hqc-mceliece/results`](../../tests/hqc-mceliece/results/) are from a complete second run on 29 November 2026, with the scripts as published here, on an x86-64 machine (Intel Xeon Platinum 8573C) with gcc 13.3.0. Every result was the same.

## How

- **Two builds in one process.** liboqs was built twice: reference only (`OQS_DIST_BUILD=OFF`, `OQS_OPT_TARGET=generic`) and with AVX2 chosen at run time (`OQS_DIST_BUILD=ON`). The symbols of the reference build were renamed with `objcopy`, so both run side by side through the public `OQS_KEM` interface. PQClean's `clean` and `avx2` implementations have their own namespaces and are linked together.
- **Official vectors.** liboqs: the hashes of `kat_kem` with 1 vector and with all vectors. PQClean: the hash of the first vector in `META.yml`. PQClean publishes only that hash, so for Classic McEliece we also generated 10 vectors in the liboqs format and compared them with the liboqs hash.
- **Each iteration.** Key generation, encapsulation and decapsulation with each variant, from the same deterministic randomness. Two cross decapsulations. From 7 to 18 ciphertexts with one bit flipped, decapsulated by both variants. From 3 to 8 public keys with one bit flipped, encapsulated by both variants. The flipped positions include the padding bits.
- **Totals.** HQC: 3,000 iterations, 6,000 cross decapsulations, 50,000 modified ciphertexts and 20,000 modified public keys. Classic McEliece, per source: 400 iterations, 800 cross decapsulations, 3,280 modified ciphertexts and 1,360 modified public keys.
- **Which code ran.** We checked with the debugger that the AVX2 functions are called and their C counterparts are not, and we counted vector instructions in the binaries.

## Result

Zero discrepancies in every row above. Every official vector matches in both variants.

## What the repositories say about these schemes

- liboqs: HQC is selected by NIST for standardisation. Classic McEliece is disabled by default since October 2026; the reasons given are recent cryptanalysis, a BSI recommendation and lack of upstream maintenance.
- PQClean is retired and archived.

## Limits

- Classic McEliece ran 40 iterations per set, not 100: the machine has two virtual cores and key generation is slow.
- PQClean's HQC has only the "clean" variant, and it is a different version of HQC: there is nothing to compare it with.
- liboqs 0.16.0 was not built. Its HQC has only the reference variant, and its Classic McEliece is the same code as the main branch.
- The repositories carry only the hash of the official vectors, not the complete files.
- Not tested: another compiler or other optimisation levels, modified secret keys, modifications of more than one bit.
- Everything ran on one x86-64 processor.

## How to reproduce

[`tests/hqc-mceliece`](../../tests/hqc-mceliece/) has `build.sh` and `run.sh`, and its README says how to run them and how to repeat a single iteration. `build.sh` clones the current tip of liboqs and PQClean; the header of each log records the commits that were built.

## Method

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs.
