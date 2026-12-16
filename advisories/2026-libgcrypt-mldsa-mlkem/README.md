# libgcrypt before 1.12.5: ML-DSA with an empty context is refused, and ML-KEM keys are not checked

**Status:** both fixed in libgcrypt 1.12.5 (7 December 2026). A zero-length ML-DSA message still cannot be passed through the plain interface, a limit of its data format; there is another way to pass it, described below.

## Summary

We ran the public Wycheproof vectors for ML-KEM and ML-DSA against libgcrypt 1.12.4, then the current release, and reported three things to the maintainers on 20 November 2026.

1. **ML-DSA, empty context.** In 1.12.2 to 1.12.4, `gcry_pk_sign` and `gcry_pk_verify` returned `GPG_ERR_INV_DATA` when the context was empty, with or without `(label "")`. The empty context is the default in FIPS 204 and what X.509 and CMS use. When we reported it, the fix was already on the main branch (October 2026) and not in a release.
2. **ML-DSA, empty message.** A zero-length message is refused with `GPG_ERR_INV_OBJ`. FIPS 204 allows it. The maintainers explain that the S-expression format, in which the message is passed, does not allow a zero-length object. It is a limit of that interface and not of the ML-DSA code.
3. **ML-KEM, input checks.** `gcry_kem_encap` accepted encapsulation keys whose coefficients are not reduced modulo q (FIPS 203, section 7.2), and `gcry_kem_decap` accepted decapsulation keys whose stored hash or embedded encapsulation key had been altered (section 7.3).

| | 1.11.3 | 1.12.2 | 1.12.4 | 1.12.5 |
|---|---|---|---|---|
| ML-DSA, valid vectors refused: empty context, non-empty message (ML-DSA-44 / -65 / -87) | no ML-DSA | **72 / 74 / 66** | **72 / 74 / 66** | 0 |
| ML-DSA, valid vectors refused: empty message | no ML-DSA | 3 / 3 / 3 | 3 / 3 / 3 | 3 / 3 / 3 |
| ML-KEM, encapsulation keys with unreduced coefficients accepted (ML-KEM-512 / -768 / -1024) | **108 / 112 / 116** | **108 / 112 / 116** | **108 / 112 / 116** | 0 |
| ML-KEM, altered decapsulation keys accepted | **2 / 2 / 2** | **2 / 2 / 2** | **2 / 2 / 2** | 0 |

Everything else in 1.12.4 and 1.12.5 agrees with the vectors. In 1.11.3 and 1.12.2, ML-KEM also accepts inputs of the wrong length; the maintainers fixed that before our report, in 1.12.3 (`Validate all KEM input lengths` in its release notes) and on the 1.11 branch, where it is not in a release yet.

We did not run 1.12.3: it does not build with the assembler of our test machine, a problem fixed in 1.12.4. Its ML-DSA and ML-KEM source files are identical to those of 1.12.4.

## Impact

Low; none of this discloses key material. Points 1 and 2 are refusals of valid input. Point 3 is a conformance gap: the library could disagree with other implementations about which keys are valid.

## Results

[C2SP/wycheproof](https://github.com/C2SP/wycheproof) at `c0cfeee06548`; libgcrypt and libgpg-error 1.62 built from the signed release tarballs of gnupg.org, static, Linux x86_64, gcc 13.3.

The vectors with an empty message are tcId 122 to 124 (ML-DSA-44), 135 to 137 (ML-DSA-65) and 148 to 150 (ML-DSA-87) of the verification files. They verify in the three 1.12 releases when the message is passed with `(flags no-prefix)` and the two FIPS 204 prefix bytes `00 00` in front of it. Signing an empty message that way also works; we tried it with ML-DSA-44.

We also ran the Wycheproof ML-DSA signing vectors (159 / 183 / 165, of which 15 / 27 / 27 need an interface that libgcrypt does not have: signing an external `mu`) on the three 1.12 releases. With the `no-prefix` form for the empty context, every deterministic signature matches the expected one. In the plain form the refusals are those of points 1 and 2. All three releases sign with the two expanded private keys per parameter set whose coefficients are out of range (`InvalidPrivateKey`). FIPS 204 does not require that check; [our signing note](../2026-mldsa-signing-and-slhdsa/) lists who does it.

Full log: [`results/run.log`](results/run.log). Its totals for ML-DSA in plain mode (75 / 77 / 69) add the first two rows of the table.

## Reproduce

```sh
cd tests/libgcrypt
./run.sh
```

The files are in [`tests/libgcrypt`](../../tests/libgcrypt/).

## What to do

Upgrade to 1.12.5. To sign or verify an empty message, use `(flags no-prefix)` and put the two bytes `00 00` in front of the message. The same form gives an empty context in 1.12.2 to 1.12.4.

The 1.11 branch has no ML-DSA, but its latest release, 1.11.3, accepts the same invalid ML-KEM keys. The checks are on that branch since 4 December 2026 and, as of 16 December, not in a release.

## Timeline

| Date | Event |
|---|---|
| 12 October 2026 | The empty context is fixed on the main branch of libgcrypt |
| 20 November 2026 | We report the three points to the GnuPG security address |
| 30 November 2026 | The maintainers send us a patch with the ML-KEM checks; we test it and send comments |
| 2 December 2026 | The revised ML-KEM patch is applied to the main branch |
| 7 December 2026 | libgcrypt 1.12.5 is released with both fixes |
| 11 December 2026 | We run the same vectors against 1.12.5 |
| 12 December 2026 | The maintainers explain why the plain interface does not take an empty message |

## Credit

The test vectors are from Project Wycheproof. The fixes are by the libgcrypt maintainers.

## Method

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs. The results above do not depend on that: `run.sh` reproduces them from public sources.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
