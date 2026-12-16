# libgcrypt: Wycheproof ML-KEM and ML-DSA vectors against four releases

Runs the [Wycheproof](https://github.com/C2SP/wycheproof) ML-KEM vectors and ML-DSA verification and signing vectors (commit `c0cfeee06548`) and a stand-alone reproducer against libgcrypt 1.11.3, 1.12.2, 1.12.4 and 1.12.5, built from the signed release tarballs of gnupg.org. It belongs to the note [libgcrypt before 1.12.5: ML-DSA with an empty context is refused, and ML-KEM keys are not checked](../../advisories/2026-libgcrypt-mldsa-mlkem/).

| File | What it is |
|---|---|
| `run.sh` | Downloads Wycheproof, libgpg-error 1.62 and the libgcrypt releases, checks the signature of each tarball, builds them statically and runs everything below |
| `mlkem_libgcrypt.c`, `mldsa_libgcrypt.c`, `sign_libgcrypt.c` | Adapters for the shared harnesses `mlkem_harness.h`, `mldsa_harness.h` and `sign_harness.h`. They only use the documented public interface (`gcry_kem_*`, `gcry_pk_*`) |
| `poc.c` | The reproducer sent with the report: ML-DSA signing and verification with an empty context, and two malformed ML-KEM-768 keys. Needs no vectors |
| `empty_message.c` | Signs and verifies a zero-length message with ML-DSA-44, through both forms, and prints which call fails |
| `mlkem_to_text.py`, `wycheproof_to_text.py`, `sign_to_text.py` | Turn the Wycheproof JSON files into one vector per line |

ML-DSA verification and signing are run twice: `MODE=plain` passes the message and the context as `(data (raw) (value <msg>) (label <ctx>))`, and for signing leaves the label out when the context is empty; `MODE=no-prefix` passes an empty context with `(flags no-prefix)` and the two FIPS 204 prefix bytes `00 00` in front of the message. Signing also passes `(random-override <rnd>)`, so that the signatures can be compared with the vectors.

The harnesses and converters are the ones of [`tests/c-libraries`](../c-libraries/) and [`tests/mldsa-signing`](../mldsa-signing/), unchanged; the Wycheproof commit in the comments of `sign_harness.h` and `sign_to_text.py` is the one used there.

## Requirements

Linux x86_64 with git, curl, gpg, gcc, make, bzip2 and python3. Everything is downloaded and built under `$WORK` (default `~/pqc-field-notes-work`). Nothing is installed system-wide.

## Run

```sh
./run.sh                 # 1.11.3, 1.12.2, 1.12.4 and 1.12.5
./run.sh 1.12.5          # one release
```

## Expected output

- **1.11.3.** ML-KEM: `encaps` and `expanded dk` as in 1.12.2. It has no call to make a key from a seed, so only the 20 `seed` vectors that the harness itself rejects are counted. It has no ML-DSA.
- **1.12.2.** ML-KEM: `encaps: INVALID ACCEPTED=128` / `132` / `136`, `expanded dk: INVALID ACCEPTED=6` and `seed: INVALID ACCEPTED=20`; in each parameter set, 20, 4 and 20 of them are inputs of the wrong length. ML-DSA as in 1.12.4.
- **1.12.4.** ML-KEM: `encaps: INVALID ACCEPTED=108` / `112` / `116` and `expanded dk: INVALID ACCEPTED=2` per parameter set. ML-DSA with `MODE=plain`: `valid rejected=75` / `77` / `69`, the valid vectors with an empty context, 3 of which also have an empty message; with `MODE=no-prefix`: none.
- **1.12.5.** ML-KEM: no invalid vector accepted. ML-DSA with `MODE=plain`: `valid rejected=3` per parameter set, the vectors with an empty message; with `MODE=no-prefix`: none.
- ML-DSA signing, in the three 1.12 releases: `no interface` for 15 / 27 / 27 vectors (external `mu`); the other 144 / 156 / 138 are run. With `MODE=no-prefix`, `valid rejected=0`, `different signatures=0` and, with expanded keys, `INVALID ACCEPTED=2` per parameter set (the `InvalidPrivateKey` vectors). With `MODE=plain`, 1.12.2 and 1.12.4 refuse every vector with an empty context, and 1.12.5 only the three per parameter set with an empty message.
- `empty_message.c`, in the three 1.12 releases: the `no-prefix` form signs and verifies; in the plain form both calls return `Invalid object`.
- In every release no invalid ML-DSA signature is accepted and no valid ML-KEM vector fails.

1.12.3 does not build with some assemblers (`operand size mismatch` in an SM4 file), a problem fixed in 1.12.4.

Our run is in [`results/run.log`](../../advisories/2026-libgcrypt-mldsa-mlkem/results/run.log) of the note.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
