# wolfSSL ML-KEM: does the implicit-rejection secret depend on `z`?

The test behind the note [`advisories/2026-wolfssl-mlkem-rejection-secret`](../../advisories/2026-wolfssl-mlkem-rejection-secret/). It builds the given wolfSSL release tags with `--enable-intelasm --enable-mlkem` and, for each, decapsulates the same invalid ciphertext with two keys that differ only in `z`.

## Requirements

Linux x86_64 with AVX2; git, autoconf, gcc and python3. Everything is downloaded under `$WORK` (default `~/wolfssl-poc-work`).

## Run

```sh
./run.sh v5.8.0-stable v5.8.2-stable v5.8.4-stable
```

## Expected output

One line per version and parameter set. 5.8.0 and 5.8.2: `SHAKE256(c[0:32] || c[104:]) -- z is not used | depends on z: NO`. 5.8.4 and later: `J(z||c) as in FIPS 203 | depends on z: yes`.

`poc.c` uses only the documented wolfCrypt interface (`wc_MlKemKey_Init`, `wc_MlKemKey_MakeKeyWithRandom`, `wc_MlKemKey_EncodePublicKey`, `wc_MlKemKey_Decapsulate`). `check.py` recomputes both candidate values with Python's `hashlib`.

The log of our run of 20 November 2026 is in [`results/run.log`](results/run.log).

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
