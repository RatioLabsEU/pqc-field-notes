# 32-bit ARM: Wycheproof ML-KEM and ML-DSA vectors under emulation

The tests behind the note [`advisories/2026-arm32`](../../advisories/2026-arm32/). Public [Wycheproof](https://github.com/C2SP/wycheproof) ML-KEM and ML-DSA vectors (commit `65ca494727a5`) against implementations built for `arm-linux-gnueabihf` and run with `qemu-arm` in user mode. It covers the gap "32-bit ARM" left by [`tests/processor-paths`](../processor-paths/).

## What runs

| Script | Implementation | Variants |
|---|---|---|
| `wolfssl.sh` | wolfSSL `f10bbcc7a15e` | `armv7a`, `armv8-32`, `armv6`, `armv4` (AArch32 assembly), `thumb2`, `thumb2-7m` (Thumb-2 assembly), `armv7a-inline`, `thumb2-inline` (their inline-assembly twins), `c` |
| `mlkem_native.sh` | mlkem-native `ba17fd668ccc` | C with NEON available and without NEON |
| `mldsa_native.sh` | mldsa-native `187df7a6adc8` | C with NEON available and without NEON (verification only) |
| `pqcrystals.sh` | kyber/ref `3edd5af59919`, dilithium/ref `d35ba3fe5449` | C with and without NEON, and an x86_64 reference run |
| `liboqs.sh` | liboqs 0.16.0 `f822b059350a` | C with and without NEON, and an x86_64 reference run |
| `openssl.sh` | OpenSSL `354f1cf64842` | `linux-armv4` with assembly and `no-asm` |
| `go_arm.sh` | Go 1.27.3 (`crypto/mlkem`, `crypto/mldsa`) and CIRCL `31be93db4772` | `GOARCH=arm GOARM=7`, with the programs in `go-mldsa/` and `go-mlkem/` |
| `m_profile.sh` | none | Checks which M-profile CPUs `qemu-arm` accepts in user mode |

The header of each script says what each variant selects.

## Requirements

Linux x86_64 with git, python3, cmake, make, autoconf/automake/libtool (for wolfSSL's `autogen.sh`), gcc, `gcc-arm-linux-gnueabihf`, `libc6-dev-armhf-cross`, `qemu-user` (`qemu-arm`), and Go for `go_arm.sh`. A clone of C2SP/wycheproof at `65ca494727a5`, given in `$WY` (default `~/pqc-build/wycheproof`); the scripts only read it.

## Run

```
WY=<wycheproof clone> bash run.sh            # or: bash run.sh wolfssl pqcrystals ...
```

Everything is written under `$WORK` (default `/tmp/arm32`): clones without history, builds, vectors as text, and one log per implementation in `$WORK/logs/`.

Two adjustments for the armhf compiler (hard float), explained in `wolfssl.sh`: wolfSSL's `armv6` and `armv4` variants also take `-marm -mfpu=vfp`, and the Thumb-2 ones `-march=armv7-a -mthumb -mfpu=vfpv3-d16` (ld does not link the R-profile objects that configure produces with the A-profile glibc).

## Pieces

- ML-KEM: `mlkem_full_harness.h` and `mlkem_full_to_text.py` (the four files: seed, seed + decapsulation, encapsulation and expanded private key), with the adapters `mlkem_*.c`. For mlkem-native, `mlkem_native_adapter.c` is the adapter of [`tests/code-reading`](../code-reading/), unchanged; the harness and the converter are the same as there.
- ML-DSA verification: `mldsa_verify_harness.h`, `mldsa_verify_to_text.py` and `mldsa_*.c`.
- ML-DSA signing: `sign_harness.h`, `sign_to_text.py` and the adapters `sign_wolfssl.c`, `sign_liboqs.c` and `sign_openssl.c`, the same as in [`tests/mldsa-signing`](../mldsa-signing/), unchanged. `sign_control.py` prepares the negative control.
- Go: `go-mldsa/main.go` and `go-mlkem/main.go`, the same as in [`tests/major-libraries`](../major-libraries/).
- `common.sh`: cloning, vectors, header, execution, controls and the code-path check.

## How to read the logs

- `rej.lib`: the library rejected the invalid vector. `rej.adapt`: **the adapter did not call the library** because the interface cannot take that input (a fixed-size array and another length, or a 256-byte context when the length goes in one byte). It does not count as a correct answer by the library. Their `tcId`s are listed.
- `DISCREPANCY`: an invalid vector accepted, or a valid one that fails (rejected, or with another result).
- Negative control: the same vectors with the expected result inverted in 7 ML-KEM vectors and 2 ML-DSA verification vectors per parameter set, and 2 per signing file (the Go programs, for Go and CIRCL, invert 2 per file they read). Exactly those discrepancies must come out in the `CONTROL` lines. liboqs has no interface to sign from a seed, so its control for the `seed` signing files is empty.
- Code path: `qemu-arm -d in_asm` logs every block it translates, with the name of the function that contains it; the scripts count how many blocks of each assembly function ran with 1 or 2 vectors. `nm` and `objdump` show, in addition, what is in the binary.
- Emulated CPU: `cortex-a15` (ARMv7-A with NEON), except wolfSSL's `armv8-32`, which uses `max`. wolfSSL's `armv6`, `armv4` and `thumb2` variants also run on `cortex-a15`, because Ubuntu's armhf glibc is ARMv7 Thumb-2.

## Expected output

- wolfSSL, OpenSSL, mlkem-native, mldsa-native, Go and CIRCL: no `DISCREPANCY` line.
- liboqs: none in ML-KEM or ML-DSA verification; 2 per parameter set in ML-DSA signing (an expanded private key with `s1` or `s2` out of range, which liboqs signs with), the same lines as in the x86_64 reference run.
- pq-crystals kyber/ref: 110 / 114 / 118 discrepancies in ML-KEM-512 / -768 / -1024 (the reference code does not check its inputs), the same lines as in the x86_64 reference run; none in dilithium/ref.

## Results

See [`results/`](results/). We first ran these tests on 25 November 2026; the logs in `results/` are from a complete second run on 29 November 2026, with the scripts as published here. Every result was the same.

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
