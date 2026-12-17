# Inputs of the wrong length that our programs did not pass to the library

Some of the programs in [`tests/major-libraries`](../major-libraries/) answer a few vectors themselves: when a key, a context or a seed does not have the length that the standard allows, they count it as rejected, or leave it out, without calling the library. Where the interface of the library cannot take that length, nothing else can be done. Where it can, the vector was not tested. This directory passes those vectors to the library with their real length.

We looked for this in our programs after a change to the test program of liboqs that corrects the same thing there ([pull request 2665](https://github.com/open-quantum-safe/liboqs/pull/2665), December 2026).

**Result: no library accepts any of them.**

| Part of `run.sh` | Vectors | Passed to | Result |
|---|---|---|---|
| `contexts` | ML-DSA contexts longer than 255 bytes: 5 per parameter set in Wycheproof, and vectors 13 and 15 of family [E10](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors/e10) | SymCrypt, liboqs 0.16.0 (two builds), PQClean | All rejected |
| `aws-lc` | ML-DSA and ML-KEM keys and ML-KEM ciphertexts of the wrong length, and the rest of the Wycheproof vectors | AWS-LC, through its `EVP_PKEY` interface | All rejected; no discrepancy in the rest |
| `seeds` | ML-KEM seeds that are not 64 bytes long: 20 per parameter set in Wycheproof | OpenSSL, BoringSSL (ML-KEM-768 and -1024), wolfSSL, SymCrypt, AWS-LC, Bouncy Castle, Go (ML-KEM-768 and -1024) and CIRCL | All refused; CIRCL does it with a panic, as it documents |

The libraries are those of `tests/major-libraries`, at the same commits and built by its script.

## Would it have seen a defect?

- **Contexts.** The control is a copy of the PQClean code without its check of the context length. The program of this directory then reports 4 invalid vectors accepted per parameter set, 2 of Wycheproof and the 2 of E10. The program of `tests/major-libraries` reports none. The other 3 Wycheproof vectors are still rejected without the check.
- **Seeds.** The control cuts or pads each seed to 64 bytes, as a library without a length check would do. All are then accepted.
- **AWS-LC.** The part `aws-lc` has no control of its own.

## What this does not cover

- wolfSSL takes the length of an ML-DSA context in one byte, and liboqs and PQClean take ML-DSA public keys without a length: those vectors cannot be passed to them.
- liboqs takes ML-KEM keys, ciphertexts and seeds without a length, and the RustCrypto and libcrux crates take the seed as a 64-byte array.
- No Wycheproof vector has encapsulation randomness of the wrong length.
- The other directories of this repository, and the older versions and other processors in them, were not run again.

## Run

```
./run.sh                 # everything
./run.sh contexts        # one part: contexts, aws-lc or seeds
```

It needs what [`tests/major-libraries`](../major-libraries/) needs for these libraries. It calls that script to build the ones that are not yet under `$WORK` (default `~/pqc-field-notes-work`).

| File | What it is |
|---|---|
| `count_lengths.py` | Counts the vectors that have an input of the wrong length |
| `mldsa_awslc_evp.c`, `mlkem_awslc_evp.c` | AWS-LC adapters for the shared harnesses, through `EVP_PKEY` |
| `seeds.h`, `seeds_*`, `go/`, `java/` | The seed test and its adapters |
| `results/run.log` | Our run of `./run.sh` |

For `contexts` there are no files of its own: `run.sh` takes the programs of `tests/major-libraries` and removes the one line, or the one condition, that leaves the vectors out.

`results/run.log` is our run of `./run.sh` on 17 December 2026, on an x86_64 machine with AVX2 (AMD Ryzen 5 5500U, Ubuntu 24.04 under WSL 2, gcc 13.3.0). The libraries had been built by a first run of this script from an empty `$WORK`, which took 9 minutes and 3 GB. The script stops if a control does not give what is said above.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
