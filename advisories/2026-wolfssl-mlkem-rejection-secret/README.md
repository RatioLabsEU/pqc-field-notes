# ML-KEM: in wolfSSL 5.8.0 and 5.8.2 built with `--enable-intelasm`, the rejection secret does not depend on the key

**Status:** fixed in 5.8.4 (November 2025). Not present in a default build. No CVE.

## Summary

When ML-KEM decapsulation receives a ciphertext that fails the re-encryption check, FIPS 203 does not return an error. It returns `J(z || c)`: a value derived from the ciphertext `c` and from `z`, a secret that is part of the decapsulation key. Without `z` nobody can tell that value from a real shared secret. This is called implicit rejection.

In wolfSSL 5.8.0 and 5.8.2, built with the Intel assembly code path (`--enable-intelasm`, also set by `--enable-all-asm`), `mlkem_derive_secret()` overwrites `z` with the start of the ciphertext before hashing. The value returned is `SHAKE256(c[0:32] || c[104:])`. It does not depend on `z`, so anyone who has the ciphertext can compute it.

| Versions | Rejection secret, with `--enable-intelasm` |
|---|---|
| 5.8.4, 5.9.0, 5.9.1, 5.9.2, 5.9.4 | `J(z \|\| c)`, as in FIPS 203 |
| 5.8.0, 5.8.2 | `SHAKE256(c[0:32] \|\| c[104:])`: `z` is not used |

A build of 5.8.0 or 5.8.2 without `--enable-intelasm` also returns a non-standard rejection value, but that one does depend on `z`. We do not cover it here.

## Impact

Low. The affected code is not in a default `./configure` build, the fix has been released for a year, and we do not claim key recovery or a break of a TLS handshake. What is lost is a property that FIPS 203 requires: with these builds a rejected ciphertext can be recognised from outside, as in the explicit-rejection variant of the transform. The Wycheproof implicit-rejection vectors fail on them.

## Where

`wolfcrypt/src/wc_mlkem_poly.c`, function `mlkem_derive_secret`, in the `#ifdef USE_INTEL_SPEEDUP` branch: lines 3191–3193 in v5.8.2-stable and 3107–3109 in v5.8.0-stable. The second `XMEMCPY` copies the start of the ciphertext to `shake256->t` instead of `shake256->t + WC_ML_KEM_SYM_SZ`, and `shake256->i` is then set to 32.

Introduced by commit `8a9e12575` (PR 8622, April 2025). Fixed by commit `074a3dbcc1`, "ML-KEM: derive secret fix" ([PR 9439](https://github.com/wolfSSL/wolfssl/pull/9439)), released in 5.8.4.

## Results

The test generates two key pairs from seeds `d || z1` and `d || z2`: same `d`, different `z`. It decapsulates the same invalid ciphertext with both and compares each result with `J(z || c)` and with `SHAKE256(c[0:32] || c[104:])`. Linux x86_64 with AVX2, gcc, `-O2`.

| Version (commit) | ML-KEM-512, -768, -1024 | Depends on `z` |
|---|---|---|
| v5.8.0-stable (`b077c81eb635`) | `SHAKE256(c[0:32] \|\| c[104:])` | **No** |
| v5.8.2-stable (`decea12e2238`) | `SHAKE256(c[0:32] \|\| c[104:])` | **No** |
| v5.8.4-stable (`59f4fa568615`) | `J(z \|\| c)` | Yes |

Full log of our run of 20 November 2026: [`results/run.log`](../../tests/wolfssl-mlkem-rejection-secret/results/run.log).

## Reproduce

```sh
cd tests/wolfssl-mlkem-rejection-secret
./run.sh v5.8.0-stable v5.8.2-stable v5.8.4-stable
```

## What to do

If you build wolfSSL yourself with `--enable-intelasm` or `--enable-all-asm` and use ML-KEM, make sure you are on 5.8.4 or later. The 5.8.4 ChangeLog mentions the fix only in a general line about ML-KEM, and there is no advisory, which is why we wrote this note.

## Timeline

| Date | Event |
|---|---|
| April 2025 | The defect is introduced (PR 8622); 5.8.0 is released with it |
| November 2025 | wolfSSL fixes it (PR 9439) and releases 5.8.4 |
| 20 November 2026 | We see the Wycheproof rejection vectors fail on 5.8.0 and 5.8.2, find the cause by comparing the two tags, and report it to wolfSSL by encrypted mail with this proof of concept. wolfSSL replies the same day: no CVE will be issued, because the affected code is outside the default build |
| 23 November 2026 | wolfSSL closes the request |

## Credit

The defect was found and fixed by wolfSSL a year before we looked. The test vectors that pointed us to it are from Project Wycheproof.

## Method

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs. The results above do not depend on that: `run.sh` reproduces them from public sources.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
