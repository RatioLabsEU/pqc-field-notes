# NSS: Wycheproof ML-KEM vectors

There are two adapters. Both use `../common/mlkem_full_harness.h`.

- **`nss_pk11_adapter.c`, public PKCS#11 interface** (`pk11pub.h`).
  - Private keys, from a seed or expanded, go in with `PK11_ImportDERPrivateKeyInfoAndReturnKey`. The adapter builds the PKCS#8 structure following RFC 9935, with the `seed` alternative (`[0]`) or `expandedKey` (`OCTET STRING`). It carries the vector's bytes with their length as is.
  - Then `PK11_Decapsulate` and `PK11_Encapsulate` are used.
  - PK11 does not let the caller fix the randomness. In encapsulation the adapter only checks that NSS accepts the valid keys and rejects the invalid ones; the ciphertext and the secret are not compared.
- **`nss_freebl_adapter.c`, internal interface** (`Kyber_NewKey`, `Kyber_Encapsulate` and `Kyber_Decapsulate` from `blapi.h`, which is a private header).
  - It is only a complement: it is the only place in NSS where `m` can be fixed.
  - For that it uses the `params_ml_kemNNN_test_mode` parameter sets. According to `lib/util/kyber.h`, they are the same as the normal ones except that they accept that seed.

Build and run (Linux x86_64, gcc, make, git, python3 and `libnspr4-dev`; a clone of [C2SP/wycheproof](https://github.com/C2SP/wycheproof) at `65ca494727a5`):

```
bash build.sh /tmp/code-reading          # clones NSS 0f58147eac44 without history and runs make; a few minutes
bash run.sh /tmp/code-reading <wycheproof clone> > nss.log
```

About the build:

- `build.sh` uses NSS's classic make (`coreconf`): `make all BUILD_OPT=1 USE_64=1 NSS_DISABLE_GTESTS=1`.
- It links against the system NSPR, `NSPR_INCLUDE_DIR=/usr/include/nspr` and `NSPR_LIB_DIR=/usr/lib/x86_64-linux-gnu`. On Ubuntu 24.04 that is 4.35; NSS releases use 4.41. NSPR only provides operating-system services and does not touch ML-KEM.
- The output is in `<work>/nss-src/dist`.

When it runs, the PK11 adapter prints which `libnss3`, `libsoftokn3` and `libfreeblpriv3` it loaded, to confirm that it is not the system NSS.

`libfreebl.a` is only the freebl loader. On the first call it opens `libfreeblpriv3.so` with `PR_LoadLibrary`. That is why the freebl adapter runs with `LD_LIBRARY_PATH=<dist>/…_OPT.OBJ/lib`; without it, every call fails with `PR_LOAD_LIBRARY_ERROR` and then with `PR_CALL_ONCE_ERROR`. This happened in an early attempt; the negative control caught it and it was fixed before the runs we report. At the end of each parameter set, the adapter prints which `libfreeblpriv3` it loaded.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
