# 32-bit ARM: the same vectors under emulation

## Summary

The note `2026-processor-paths` left 32-bit ARM out. We ran the Wycheproof ML-KEM and ML-DSA vectors (C2SP/wycheproof at `65ca494727a5`) against implementations cross-compiled for `arm-linux-gnueabihf` with gcc 13.3.0 and run with `qemu-arm` 8.2.2 in user mode. We first ran these tests on 25 November 2026; the logs in [`tests/arm32/results`](../../tests/arm32/results/) are from a complete second run on 29 November 2026, with the scripts as published here. Every result was the same.

We found no discrepancy specific to 32 bits. Two groups of discrepancies appeared, both already known and not related to 32 bits: an x86-64 run of the same commit gives exactly the same lines.

## Who has code of their own for 32-bit ARM

- **wolfSSL** (`f10bbcc7a15e`): ML-KEM in integer assembly with four paths depending on the architecture, ML-DSA with NEON, SHA-3 with and without NEON, and ML-KEM in Thumb-2 for Cortex-M.
- **OpenSSL** (`354f1cf64842`): ML-KEM and ML-DSA in C; SHA-3 in ARMv4 assembly.
- **M profile (microcontrollers) only, not runnable here:** the `armv81m` back ends of mlkem-native and mldsa-native (experimental, disabled) and pqm4.
- **The others** have only portable C on 32 bits.

## Result

| Implementation and variants | ML-KEM (512 / 768 / 1024) | ML-DSA (44 / 65 / 87) | Discrepancies |
|---|---|---|---|
| wolfSSL `f10bbcc7a15e`, 9 variants (`armv7a`, `armv8-32`, `armv6`, `armv4`, `thumb2`, `thumb2-7m`, two with inline assembly, and C) | 570 / 575 / 580 vectors | verification and signing | **0** |
| OpenSSL `354f1cf64842`, with and without assembly | 570 / 575 / 580 | verification and signing | **0** |
| mlkem-native `ba17fd668ccc`, with and without NEON | 570 / 575 / 580 | not run | 0 |
| mldsa-native `187df7a6adc8`, with and without NEON | not run | verification | 0 |
| liboqs 0.16.0 `f822b059350a`, with and without NEON | 570 / 575 / 580 | verification and signing | 0 in ML-KEM and in verification; **2 per parameter set in ML-DSA signing**, the same on x86-64 |
| pq-crystals reference code (kyber `3edd5af59919`, dilithium `d35ba3fe5449`) | 570 / 575 / 580 | verification | **110 / 114 / 118 in ML-KEM**, the same on x86-64; 0 in ML-DSA |
| Go 1.27.3 and CIRCL `31be93db4772` (`GOARCH=arm`) | ML-KEM | verification | 0 |

The ML-KEM counts are the four Wycheproof files per parameter set: key generation from a seed, decapsulation from a seed, encapsulation, and decapsulation with an expanded private key.

The two groups of discrepancies were known before this run:

- **Kyber reference code:** it does not perform the FIPS 203 input checks, by design. See `2026-mlkem-input-validation`.
- **liboqs, ML-DSA signing:** it signs with an expanded private key whose `s1` or `s2` is out of range. This was already seen in `2026-mldsa-signing-and-slhdsa`; FIPS 204 does not require that check.

We checked that the 32-bit code is what runs with the log of executed blocks of `qemu-arm` (`-d in_asm`) and by disassembling each variant. Every row passed its negative control: the same vectors with the expected result inverted in a few of them, which must come out as exactly those discrepancies. liboqs has no interface to sign from a seed, so its signing results and its signing control cover the expanded-key files only.

## Limits

- Everything is emulation, without real hardware. wolfSSL's `armv6`, `armv4` and Thumb-2 variants ran on an emulated ARMv7-A CPU, not on one of their own profile.
- Microcontroller code (Cortex-M) was not run.
- Not taken to 32 bits, because they have no code of their own for it: AWS-LC, BoringSSL, PQClean, Botan, SymCrypt, NSS, libcrux, RustCrypto and Bouncy Castle.

## How to reproduce

[`tests/arm32`](../../tests/arm32/) has one script per implementation and `run.sh`, which runs them all. Its README lists the requirements and says how to read the logs.

## Method

The research strategy and the test code were designed and written with AI assistance, and the tests were run with AI tooling (Claude Fable 5.2, by Anthropic), under the direction of RatioLabs.
