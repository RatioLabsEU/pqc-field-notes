# HQC and Classic McEliece: reference against AVX2

The tests behind the note [`advisories/2026-hqc-mceliece-avx2-vs-reference`](../../advisories/2026-hqc-mceliece-avx2-vs-reference/). The idea is the same as for ML-DSA: compare the optimised variant (AVX2) with the reference one, with the official known-answer tests (KAT) and against each other with fixed randomness.

## Files

- `harness.c`, `harness.h`: deterministic generator (ChaCha20; key = seed ‖ iteration ‖ phase ‖ `veta5-hqcmce`, a fixed 12-byte label) and the test engine: (b) differential test of key generation, encapsulation and decapsulation; (c) cross test; (d) ciphertext with one bit flipped (fixed positions per segment, the padding and salt bits in HQC, the padding bits in 6960119, and two random positions per iteration); extra: public key with one bit flipped (padding bits included) and encapsulation by both variants.
- `backend_liboqs.c`: liboqs built twice (ref: `OQS_DIST_BUILD=OFF`, `OQS_OPT_TARGET=generic`; avx2: `OQS_DIST_BUILD=ON`, which chooses AVX2 at run time). The ref library is linked with its symbols renamed to `REF_…` (`objcopy --redefine-syms`), so both builds run in the same process through the public `OQS_KEM` interface.
- `backend_pqclean.c`: PQClean's Classic McEliece `clean` and `avx2` in the same process. PQClean has no AVX2 HQC: HQC only goes through the KAT.
- `kat_all_pqclean.c`: generates 10 vectors with the NIST DRBG in the format of liboqs's `kat_kem --all`, to compare PQClean with the "all" hash in liboqs's `tests/KATs/kem/kats.json`.
- `check_padding.c`: a single case (seed 20261125, iteration 0) that prints what liboqs ref and avx2 return when a padding bit of the ciphertext or of the public key is flipped (HQC and 6960119/6960119f).
- `build.sh`: clones (if missing) and builds everything in `$W` (default `/tmp/hqc_mceliece`).
- `run.sh`: liboqs KAT (`kat_kem`, 1 vector and "all") and PQClean KAT (`nistkat` against `META.yml`), the check with gdb and `objdump` that the AVX2 code runs, and the differential test in parallel. Writes `$W/logs/hqc.log` and `$W/logs/classic_mceliece.log`.

## Requirements

An x86_64 machine with AVX2, BMI1, PCLMULQDQ and POPCNT, with gcc, cmake, gdb, git and python3.

`build.sh` clones the current tip of liboqs and PQClean (`--depth 1`). Our run used liboqs main at `3ad27a398f00` and PQClean at `0586a824fc0d`. The header of each log records the commits that were built.

## Run

```bash
mkdir -p /tmp/hqc_mceliece/hqc-mceliece
cp harness.c harness.h backend_liboqs.c backend_pqclean.c kat_all_pqclean.c check_padding.c build.sh run.sh /tmp/hqc_mceliece/hqc-mceliece/
bash /tmp/hqc_mceliece/hqc-mceliece/build.sh
ITER_HQC=1000 ITER_MCE=40 SEED=20261125 P=1 bash /tmp/hqc_mceliece/hqc-mceliece/run.sh
```

In the run published in [`results/`](results/) (2 threads) this took about 80 minutes: about 7 minutes of KAT and gdb, and 4,362 s for the differential test. With `ITER_MCE=100` it takes more than an hour and a half.

To repeat one iteration (the seed and the iteration are printed on every `DISCREPANCY` line of the logs):

```bash
cd /tmp/hqc_mceliece
./hqcmce_liboqs  --seed 20261125 --from 417 --iter-hqc 1 --iter-mce 1 --only HQC-5
./hqcmce_pqclean --seed 20261125 --from 42  --iter-mce 1 --only mceliece6960119
```

## Expected output

- Every KAT line ends in `MATCHES`.
- Every `SUMMARY` line has `DISCREPANCIES_TOTAL=0`, and the last lines of each log read `DISCREPANCY lines: 0 · FAILURE: 0 · ACCEPTED: 0`.
- In the gdb section, the `AVX256` (HQC) and `AVX2` (Classic McEliece) functions of the avx2 build are called, and their C counterparts in that build are not.

## Results

See [`results/`](results/). We first ran these tests on 25 November 2026; the logs in `results/` are from a complete second run on 29 November 2026, with the scripts as published here. Every result was the same.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
