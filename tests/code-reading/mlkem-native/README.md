# Stand-alone mlkem-native: Wycheproof vectors

`mlkem_native_adapter.c` runs all the Wycheproof ML-KEM files through mlkem-native built on its own, without liboqs or AWS-LC. It uses only the interface of `mlkem/mlkem_native.h`: `keypair_derand`, `enc_derand`, `dec`, `check_pk` and `check_sk`.

Build and run (Linux x86_64, gcc, git and python3; a clone of [C2SP/wycheproof](https://github.com/C2SP/wycheproof) at `65ca494727a5`):

```
bash run.sh /tmp/code-reading <wycheproof clone> > mlkem_native.log
```

The script does this:

1. Clones commit `ba17fd668ccc` (19 November 2026) without history. The last release, v2.0.0 of 7 August 2026, is older.
2. Converts the JSON files to text with `../common/mlkem_full_to_text.py`.
3. Builds `mlkem/mlkem_native.c` and `mlkem_native_asm.S` three times, once per level, with the default configuration. This gives each level its own prefix (`PQCP_MLKEM_NATIVE_MLKEM512_`…).
4. Repeats step 3 in two variants:
   - `c`: `-O2`.
   - `native`: `-mavx2 -mbmi2 -DMLK_CONFIG_USE_NATIVE_BACKEND_ARITH -DMLK_CONFIG_USE_NATIVE_BACKEND_FIPS202`.
5. Links the adapter with `../common/mlkem_full_harness.h`. In the `native` variant, if `gdb` is present, it checks that the native code really runs: it sets a breakpoint at `PQCP_MLKEM_NATIVE_MLKEM768_ntt_avx2_asm`.
6. Runs the three parameter sets and then a negative control, with 7 vectors per set whose expected result is inverted.

The interface takes fixed-size arrays. If a seed, a key or a ciphertext has another length, it cannot be passed to the library: it appears in the `rej.adapt` column, not as a rejection by the library. `enc_derand` and `dec` are called directly, without `check_pk` or `check_sk` before them. `check_pk` and `check_sk` are then called separately, and the adapter counts whether they agree with `enc_derand` and `dec`.

To rebuild only the adapter, `MLKN_COMMIT` has to be defined. The script does it:

```
gcc -O2 -std=c99 -DMLKN_COMMIT='"ba17fd668ccc"' -I<mlkem-native>/mlkem -I../common mlkem_native_adapter.c mlk512.o mlk512_asm.o mlk768.o mlk768_asm.o mlk1024.o mlk1024_asm.o -o mk
./mk mlkem_768.txt 768
```

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
