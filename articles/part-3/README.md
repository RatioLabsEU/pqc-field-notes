# Part 3 · What do the public post-quantum test vectors miss?

Published on 9 December 2026.

- Article: https://ratiolabs.eu/research/pqc-field-notes-part-3/
- Also on Medium: https://medium.com/@ratiolabsEU/what-do-the-public-post-quantum-test-vectors-miss-bede9898d19a

The vectors behind that article, the programs that generate them, the measurements and the logs of our runs are in a repository of their own, [RatioLabsEU/pqc-edge-vectors](https://github.com/RatioLabsEU/pqc-edge-vectors), so that the vectors can be used without the rest. This page says where each section of the article is in it.

## Where each section is

| Section of the article | In `pqc-edge-vectors` |
|---|---|
| 2. Measuring before writing vectors | [`measurements/`](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/measurements), part 1 |
| 3. The rounding boundary of ML-KEM | Vectors: [`vectors/e11`](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors/e11), [`vectors/e12`](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors/e12). Runs: [`cross-checks/harnesses`](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/cross-checks/harnesses), [`cross-checks/wolfssl-x86-older`](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/cross-checks/wolfssl-x86-older), [`cross-checks/wolfssl-neon`](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/cross-checks/wolfssl-neon), [`cross-checks/libsodium`](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/cross-checks/libsodium) |
| 4. The other families | [`vectors/`](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/vectors), one directory per family, each with what the public vectors cover, what the family adds and the runs. The XMSS observation: [`cross-checks/xmss`](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/cross-checks/xmss) |
| 5. How much these vectors are worth | [`measurements/REAL_DEFECTS.md`](https://github.com/RatioLabsEU/pqc-edge-vectors/blob/main/measurements/REAL_DEFECTS.md) and [`measurements/`](https://github.com/RatioLabsEU/pqc-edge-vectors/tree/main/measurements), parts 2 and 3 |

## Running

In `pqc-edge-vectors`, `regenerate.sh` rebuilds every vector file and compares it with `SHA256SUMS`, and each directory under `cross-checks/` holds the script that downloads the public sources, builds them and runs the vectors, with the log of our run.
