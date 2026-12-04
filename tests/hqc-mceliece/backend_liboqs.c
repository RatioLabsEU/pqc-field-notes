/*
 * liboqs: "ref" build (OQS_DIST_BUILD=OFF, OQS_OPT_TARGET=generic: reference code only) against the "avx2" build
 * (OQS_DIST_BUILD=ON: chooses AVX2 at run time), both in the same process.
 *
 * The "ref" library is linked with all its global symbols renamed with the prefix REF_
 * (objcopy --redefine-syms; see build.sh), so REF_OQS_KEM_new returns the object of the reference build and
 * OQS_KEM_new the one of the AVX2 build. Both use the same deterministic generator of the harness
 * (OQS_randombytes_custom_algorithm in each of them).
 *
 * Usage: hqcmce_liboqs [--seed S] [--iter-hqc N] [--iter-mce N] [--from K] [--only NAME]
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <oqs/oqs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "harness.h"

extern void REF_OQS_init(void);
extern OQS_KEM *REF_OQS_KEM_new(const char *method_name);
extern void REF_OQS_KEM_free(OQS_KEM *kem);
extern void REF_OQS_randombytes_custom_algorithm(void (*algorithm_ptr)(uint8_t *, size_t));

static void rng(uint8_t *out, size_t n) { drbg_bytes(out, n); }

static int w_keypair(void *c, uint8_t *pk, uint8_t *sk) { return (int)((OQS_KEM *)c)->keypair(pk, sk); }
static int w_enc(void *c, uint8_t *ct, uint8_t *ss, const uint8_t *pk) { return (int)((OQS_KEM *)c)->encaps(ct, ss, pk); }
static int w_dec(void *c, uint8_t *ss, const uint8_t *ct, const uint8_t *sk) { return (int)((OQS_KEM *)c)->decaps(ss, ct, sk); }

typedef struct {
    const char *name;
    int family;
    unsigned hqc_n, nrows, ncols;
} scheme_t;

static const scheme_t SCHEMES[] = {
    {"HQC-1", FAMILY_HQC, 17669, 0, 0},
    {"HQC-3", FAMILY_HQC, 35851, 0, 0},
    {"HQC-5", FAMILY_HQC, 57637, 0, 0},
    {"Classic-McEliece-348864", FAMILY_MCELIECE, 0, 768, 2720},
    {"Classic-McEliece-348864f", FAMILY_MCELIECE, 0, 768, 2720},
    {"Classic-McEliece-460896", FAMILY_MCELIECE, 0, 1248, 3360},
    {"Classic-McEliece-460896f", FAMILY_MCELIECE, 0, 1248, 3360},
    {"Classic-McEliece-6688128", FAMILY_MCELIECE, 0, 1664, 5024},
    {"Classic-McEliece-6688128f", FAMILY_MCELIECE, 0, 1664, 5024},
    {"Classic-McEliece-6960119", FAMILY_MCELIECE, 0, 1547, 5413},
    {"Classic-McEliece-6960119f", FAMILY_MCELIECE, 0, 1547, 5413},
    {"Classic-McEliece-8192128", FAMILY_MCELIECE, 0, 1664, 6528},
    {"Classic-McEliece-8192128f", FAMILY_MCELIECE, 0, 1664, 6528},
};

int main(int argc, char **argv) {
    uint64_t seed = 20261125;
    unsigned long long iter_hqc = 1000, iter_mce = 100, from = 0;
    const char *only = NULL;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--seed") && i + 1 < argc) seed = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--iter-hqc") && i + 1 < argc) iter_hqc = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--iter-mce") && i + 1 < argc) iter_mce = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--from") && i + 1 < argc) from = strtoull(argv[++i], NULL, 10);
        else if (!strcmp(argv[i], "--only") && i + 1 < argc) only = argv[++i];
        else { fprintf(stderr, "unknown argument: %s\n", argv[i]); return 2; }
    }
    OQS_init();
    REF_OQS_init();
    OQS_randombytes_custom_algorithm(rng);
    REF_OQS_randombytes_custom_algorithm(rng);

    int global_failure = 0;
    for (size_t e = 0; e < sizeof SCHEMES / sizeof SCHEMES[0]; e++) {
        const scheme_t *E = &SCHEMES[e];
        if (only && strcmp(only, E->name)) continue;
        OQS_KEM *kref = REF_OQS_KEM_new(E->name);
        OQS_KEM *kavx = OQS_KEM_new(E->name);
        if (!kref || !kavx) {
            printf("NOT_AVAILABLE origin=liboqs scheme=%s ref=%p avx2=%p\n", E->name, (void *)kref, (void *)kavx);
            continue;
        }
        if (kref->length_public_key != kavx->length_public_key || kref->length_ciphertext != kavx->length_ciphertext ||
            kref->length_secret_key != kavx->length_secret_key || kref->length_shared_secret != kavx->length_shared_secret) {
            printf("DISCREPANCY origin=liboqs scheme=%s field=lengths\n", E->name);
            global_failure = 1;
            continue;
        }
        params_t p = {E->name, E->family, kavx->length_public_key, kavx->length_secret_key,
                      kavx->length_ciphertext, kavx->length_shared_secret, E->hqc_n, E->nrows, E->ncols};
        variant_t A = {"ref(build generic)", kref, w_keypair, w_enc, w_dec};
        variant_t B = {"avx2(build dist, run-time dispatch)", kavx, w_keypair, w_enc, w_dec};
        printf("SCHEME origin=liboqs scheme=%s version=%s pk=%zu sk=%zu ct=%zu ss=%zu\n", E->name,
               kavx->alg_version, p.pk_len, p.sk_len, p.ct_len, p.ss_len);
        fflush(stdout);
        result_t r;
        unsigned long long n = (E->family == FAMILY_HQC) ? iter_hqc : iter_mce;
        run_tests("liboqs", &p, &A, &B, seed, from, n, stdout, &r);
        print_summary(stdout, "liboqs", &p, &A, &B, seed, from, &r);
        REF_OQS_KEM_free(kref);
        OQS_KEM_free(kavx);
    }
    return global_failure;
}
