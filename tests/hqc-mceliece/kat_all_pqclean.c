/*
 * Multi-vector KAT for one PQClean implementation, with the same format and the same generator (NIST AES-256 CTR
 * DRBG, entropy 0..47) as `kat_kem <alg> --all` in liboqs.
 * It is used to compare the SHA-256 of the output with the "all" value in liboqs's tests/KATs/kem/kats.json
 * (10 vectors for Classic McEliece). PQClean only publishes the hash of the first vector (META.yml).
 *
 * Built once per scheme and implementation with -DPQCLEAN_NAMESPACE=PQCLEAN_<SCHEME>_<IMPL>
 * and -I<implementation directory>, linking test/common/nistkatrng.c, common/aes.c and common/fips202.c.
 * Usage: kat_all_<scheme>_<impl> N
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "api.h"
#include "randombytes.h"

#define PASTER(x, y) x##_##y
#define EVALUATOR(x, y) PASTER(x, y)
#define NAMESPACE(fun) EVALUATOR(PQCLEAN_NAMESPACE, fun)

#define CRYPTO_BYTES           NAMESPACE(CRYPTO_BYTES)
#define CRYPTO_PUBLICKEYBYTES  NAMESPACE(CRYPTO_PUBLICKEYBYTES)
#define CRYPTO_SECRETKEYBYTES  NAMESPACE(CRYPTO_SECRETKEYBYTES)
#define CRYPTO_CIPHERTEXTBYTES NAMESPACE(CRYPTO_CIPHERTEXTBYTES)

#define crypto_kem_keypair NAMESPACE(crypto_kem_keypair)
#define crypto_kem_enc     NAMESPACE(crypto_kem_enc)
#define crypto_kem_dec     NAMESPACE(crypto_kem_dec)

void nist_kat_init(uint8_t *entropy_input, const uint8_t *personalization_string, int security_strength);

static void fprintBstr(FILE *fp, const char *S, const uint8_t *A, size_t L) {
    fprintf(fp, "%s", S);
    for (size_t i = 0; i < L; i++) fprintf(fp, "%02X", A[i]);
    if (L == 0) fprintf(fp, "00");
    fprintf(fp, "\n");
}

static uint8_t pk[CRYPTO_PUBLICKEYBYTES];
static uint8_t sk[CRYPTO_SECRETKEYBYTES];
static uint8_t ct[CRYPTO_CIPHERTEXTBYTES];
static uint8_t sse[CRYPTO_BYTES], ssd[CRYPTO_BYTES];

int main(int argc, char **argv) {
    size_t n = argc > 1 ? (size_t)strtoul(argv[1], NULL, 10) : 10;
    uint8_t entropy[48];
    uint8_t (*seeds)[48] = malloc(n * 48);
    if (!seeds) return 1;
    for (int i = 0; i < 48; i++) entropy[i] = (uint8_t)i;
    /* Same order as liboqs: the seeds come one after another from the master DRBG
     * (liboqs saves and restores its state between vectors; here they are all drawn first). */
    nist_kat_init(entropy, NULL, 256);
    for (size_t c = 0; c < n; c++) randombytes(seeds[c], 48);
    for (size_t c = 0; c < n; c++) {
        printf("count = %zu\n", c);
        fprintBstr(stdout, "seed = ", seeds[c], 48);
        nist_kat_init(seeds[c], NULL, 256);
        if (crypto_kem_keypair(pk, sk) != 0) { fprintf(stderr, "keypair fails\n"); return 2; }
        fprintBstr(stdout, "pk = ", pk, sizeof pk);
        fprintBstr(stdout, "sk = ", sk, sizeof sk);
        if (crypto_kem_enc(ct, sse, pk) != 0) { fprintf(stderr, "enc fails\n"); return 3; }
        fprintBstr(stdout, "ct = ", ct, sizeof ct);
        fprintBstr(stdout, "ss = ", sse, sizeof sse);
        if (c != n - 1) printf("\n");
        if (crypto_kem_dec(ssd, ct, sk) != 0 || memcmp(sse, ssd, sizeof sse) != 0) {
            fprintf(stderr, "dec does not recover the secret in vector %zu\n", c);
            return 4;
        }
    }
    free(seeds);
    return 0;
}
