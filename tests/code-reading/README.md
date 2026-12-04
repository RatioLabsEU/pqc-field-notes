# Code reading: the executed part

The note [`advisories/2026-code-reading-two-patterns`](../../advisories/2026-code-reading-two-patterns/) is mostly code reading, which no script reproduces. This directory has the scripts for the part we also ran: all the [Wycheproof](https://github.com/C2SP/wycheproof) ML-KEM files (commit `65ca494727a5`) through three libraries that until then we had only read.

| Directory | Library | Commit | Variants |
|---|---|---|---|
| [`mlkem-native/`](mlkem-native/) | mlkem-native, stand-alone | `ba17fd668ccc` | portable C; native x86_64 back end (AVX2) |
| [`botan/`](botan/) | Botan | `3a5a820fa54e` (3.14.1) | portable build; AVX2 build; AVX2 build with AVX2 disabled through `BOTAN_CLEAR_CPUID` |
| [`nss/`](nss/) | NSS | `0f58147eac44` (3.135 Beta) | public PKCS#11 interface (`PK11_*`); internal freebl interface (`Kyber_*`) |

`common/` has the shared pieces:

- `mlkem_full_to_text.py` converts four Wycheproof files per parameter set into one line per vector: `mlkem_NNN_keygen_seed_test.json` (type `K`), `mlkem_NNN_test.json` (`D`), `mlkem_NNN_encaps_test.json` (`E`) and `mlkem_NNN_semi_expanded_decaps_test.json` (`X`). That is 570, 575 and 580 vectors for ML-KEM-512, -768 and -1024. With the argument `control` it writes a negative-control file in which one valid and one invalid vector per file have their expected result inverted (7 per parameter set; the keygen file has no invalid vectors).
- `mlkem_full_harness.h` runs those lines through an adapter and separates "the library rejects it" (`rej.lib`) from "the adapter could not pass it to the library" (`rej.adapt`), which is not counted as a correct rejection.

## Requirements

Linux x86_64 with gcc, g++ (C++20), make, git, python3, and `libnspr4-dev` for NSS; `gdb` is optional and is used to check that the AVX2 code runs. Each `run.sh` takes a working directory (default `/tmp/code-reading`) and the path of a Wycheproof clone at `65ca494727a5` (default `~/pqc-build/wycheproof`). Each subdirectory's README has the details; the portable Botan build has to be prepared beforehand, as described in [`botan/README.md`](botan/README.md).

## Expected output

- Every `SUMMARY` line ends in `DISCREPANCIES=0`.
- Every negative control gives 7 discrepancies, all 7 in `CONTROL` vectors.
- mlkem-native: 64 invalid vectors per parameter set have a wrong length and appear under `rej.adapt`, because the interface takes fixed-size arrays.
- NSS through PKCS#11: the encapsulation randomness cannot be fixed, so for the 133 valid encapsulation vectors per set only acceptance of the key is checked.

## Results

See [`results/`](results/). We first ran these tests on 25 November 2026; the logs in `results/` are from a complete second run on 29 November 2026, with the scripts as published here. Every result was the same.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
