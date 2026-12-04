/*
 * PQClean: Classic McEliece "clean" against "avx2", linked into the same process
 * (the symbols carry their own namespace: PQCLEAN_<SCHEME>_CLEAN_ and PQCLEAN_<SCHEME>_AVX2_).
 * PQClean has no AVX2 variant of HQC: HQC only goes through the KAT (see run.sh).
 *
 * The randomness of both variants comes from PQCLEAN_randombytes, which here is the harness's deterministic generator.
 *
 * Usage: hqcmce_pqclean [--seed S] [--iter-mce N] [--from K] [--only NAME]
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"

#include "crypto_kem/mceliece348864/clean/api.h"
#include "crypto_kem/mceliece348864/avx2/api.h"
#include "crypto_kem/mceliece348864f/clean/api.h"
#include "crypto_kem/mceliece348864f/avx2/api.h"
#include "crypto_kem/mceliece460896/clean/api.h"
#include "crypto_kem/mceliece460896/avx2/api.h"
#include "crypto_kem/mceliece460896f/clean/api.h"
#include "crypto_kem/mceliece460896f/avx2/api.h"
#include "crypto_kem/mceliece6688128/clean/api.h"
#include "crypto_kem/mceliece6688128/avx2/api.h"
#include "crypto_kem/mceliece6688128f/clean/api.h"
#include "crypto_kem/mceliece6688128f/avx2/api.h"
#include "crypto_kem/mceliece6960119/clean/api.h"
#include "crypto_kem/mceliece6960119/avx2/api.h"
#include "crypto_kem/mceliece6960119f/clean/api.h"
#include "crypto_kem/mceliece6960119f/avx2/api.h"
#include "crypto_kem/mceliece8192128/clean/api.h"
#include "crypto_kem/mceliece8192128/avx2/api.h"
#include "crypto_kem/mceliece8192128f/clean/api.h"
#include "crypto_kem/mceliece8192128f/avx2/api.h"

int PQCLEAN_randombytes(uint8_t *output, size_t n);
int PQCLEAN_randombytes(uint8_t *output, size_t n) {
    drbg_bytes(output, n);
    return 0;
}

#define WRAPPERS(NS, IMPL)                                                                               \
    static int NS##_##IMPL##_kp(void *c, uint8_t *pk, uint8_t *sk) {                                     \
        (void)c; return PQCLEAN_##NS##_##IMPL##_crypto_kem_keypair(pk, sk);                              \
    }                                                                                                    \
    static int NS##_##IMPL##_enc(void *c, uint8_t *ct, uint8_t *ss, const uint8_t *pk) {                 \
        (void)c; return PQCLEAN_##NS##_##IMPL##_crypto_kem_enc(ct, ss, pk);                              \
    }                                                                                                    \
    static int NS##_##IMPL##_dec(void *c, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) {           \
        (void)c; return PQCLEAN_##NS##_##IMPL##_crypto_kem_dec(ss, ct, sk);                              \
    }

#define LIST(X)                                                     \
    X(MCELIECE348864, "mceliece348864", 768, 2720)                  \
    X(MCELIECE348864F, "mceliece348864f", 768, 2720)                \
    X(MCELIECE460896, "mceliece460896", 1248, 3360)                 \
    X(MCELIECE460896F, "mceliece460896f", 1248, 3360)               \
    X(MCELIECE6688128, "mceliece6688128", 1664, 5024)               \
    X(MCELIECE6688128F, "mceliece6688128f", 1664, 5024)             \
    X(MCELIECE6960119, "mceliece6960119", 1547, 5413)               \
    X(MCELIECE6960119F, "mceliece6960119f", 1547, 5413)             \
    X(MCELIECE8192128, "mceliece8192128", 1664, 6528)               \
    X(MCELIECE8192128F, "mceliece8192128f", 1664, 6528)

#define X_WRAP(NS, nm, r, c) WRAPPERS(NS, CLEAN) WRAPPERS(NS, AVX2)
LIST(X_WRAP)

typedef struct {
    const char *name;
    unsigned nrows, ncols;
    size_t pk, sk, ct, ss;
    size_t pk2, sk2, ct2, ss2; /* sizes of the avx2 variant, to check that they match */
    variant_t A, B;
} entry_t;

#define X_ENT(NS, nm, r, c)                                                                                    \
    {nm, r, c,                                                                                                 \
     PQCLEAN_##NS##_CLEAN_CRYPTO_PUBLICKEYBYTES, PQCLEAN_##NS##_CLEAN_CRYPTO_SECRETKEYBYTES,                   \
     PQCLEAN_##NS##_CLEAN_CRYPTO_CIPHERTEXTBYTES, PQCLEAN_##NS##_CLEAN_CRYPTO_BYTES,                           \
     PQCLEAN_##NS##_AVX2_CRYPTO_PUBLICKEYBYTES, PQCLEAN_##NS##_AVX2_CRYPTO_SECRETKEYBYTES,                     \
     PQCLEAN_##NS##_AVX2_CRYPTO_CIPHERTEXTBYTES, PQCLEAN_##NS##_AVX2_CRYPTO_BYTES,                             \
     {"clean", NULL, NS##_CLEAN_kp, NS##_CLEAN_enc, NS##_CLEAN_dec},                                           \
     {"avx2", NULL, NS##_AVX2_kp, NS##_AVX2_enc, NS##_AVX2_dec}},

static const entry_t ENTRIES[] = {LIST(X_ENT)};

int main(int argc, char **argv) {
    uint64_t seed = 20261125;
    unsigned long long iter_mce = 100, from = 0;
    const char *only = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--seed") && i + 1 < argc) seed = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--iter-mce") && i + 1 < argc) iter_mce = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--from") && i + 1 < argc) from = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--only") && i + 1 < argc) only = argv[++i];
        else { fprintf(stderr, "unknown argument: %s\n", argv[i]); return 2; }
    }
    int failure = 0;
    for (size_t e = 0; e < sizeof ENTRIES / sizeof ENTRIES[0]; e++) {
        const entry_t *E = &ENTRIES[e];
        if (only && strcmp(only, E->name)) continue;
        if (E->pk != E->pk2 || E->sk != E->sk2 || E->ct != E->ct2 || E->ss != E->ss2) {
            printf("DISCREPANCY origin=PQClean scheme=%s field=lengths\n", E->name);
            failure = 1;
            continue;
        }
        params_t p = {E->name, FAMILY_MCELIECE, E->pk, E->sk, E->ct, E->ss, 0, E->nrows, E->ncols};
        printf("SCHEME origin=PQClean scheme=%s pk=%zu sk=%zu ct=%zu ss=%zu\n", E->name, p.pk_len, p.sk_len,
               p.ct_len, p.ss_len);
        fflush(stdout);
        result_t r;
        run_tests("PQClean", &p, &E->A, &E->B, seed, from, iter_mce, stdout, &r);
        print_summary(stdout, "PQClean", &p, &E->A, &E->B, seed, from, &r);
    }
    return failure;
}
