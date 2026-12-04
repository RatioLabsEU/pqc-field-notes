/*
 * Spot check of what the two liboqs builds (ref and avx2) return when padding bits are flipped, to describe the
 * behaviour and not only that it matches.
 * Seed 20261125, iteration 0, with the same generator as the harness.
 * Linked like hqcmce_liboqs (see build.sh): harness.c + liboqs avx2 + liboqs ref with prefixed symbols.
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
extern void REF_OQS_randombytes_custom_algorithm(void (*algorithm_ptr)(uint8_t *, size_t));
static void rng(uint8_t *out, size_t n) { drbg_bytes(out, n); }

static void hx(const char *e, const uint8_t *x, size_t n) {
    printf("%s", e);
    for (size_t i = 0; i < n && i < 8; i++) printf("%02x", x[i]);
    printf("...");
}

static int all(const uint8_t *x, size_t n, uint8_t v) {
    for (size_t i = 0; i < n; i++) if (x[i] != v) return 0;
    return 1;
}

static void probe(const char *alg, size_t ct_byte, unsigned ct_bit, const char *ct_name,
                  size_t pk_byte, unsigned pk_bit, const char *pk_name) {
    OQS_KEM *R = REF_OQS_KEM_new(alg), *A = OQS_KEM_new(alg);
    uint8_t *pk = malloc(R->length_public_key), *sk = malloc(R->length_secret_key);
    uint8_t *ct = malloc(R->length_ciphertext), *ct2 = malloc(R->length_ciphertext), *ct3 = malloc(R->length_ciphertext);
    uint8_t ss[64], s1[64], s2[64];
    drbg_set(20261125, 0, PHASE_KEYPAIR);
    R->keypair(pk, sk);
    drbg_set(20261125, 0, PHASE_ENCAPS);
    R->encaps(ct, ss, pk);

    memcpy(ct2, ct, R->length_ciphertext);
    ct2[ct_byte] ^= (uint8_t)(1u << ct_bit);
    int ra = R->decaps(s1, ct2, sk), rb = A->decaps(s2, ct2, sk);
    printf("%s ct %s (byte %zu bit %u): ref return=%d ", alg, ct_name, ct_byte, ct_bit, ra);
    hx("ss=", s1, R->length_shared_secret);
    printf(" | avx2 return=%d ", rb);
    hx("ss=", s2, R->length_shared_secret);
    printf(" | equal=%d | equal_to_original=%d | all_0xff=%d\n", !memcmp(s1, s2, R->length_shared_secret),
           !memcmp(s1, ss, R->length_shared_secret), all(s1, R->length_shared_secret, 0xff));

    uint8_t *pk2 = malloc(R->length_public_key);
    memcpy(pk2, pk, R->length_public_key);
    pk2[pk_byte] ^= (uint8_t)(1u << pk_bit);
    drbg_set(20261125, 0, PHASE_ENCAPS);
    ra = R->encaps(ct2, s1, pk2);
    drbg_set(20261125, 0, PHASE_ENCAPS);
    rb = A->encaps(ct3, s2, pk2);
    printf("%s pk %s (byte %zu bit %u): ref return=%d ", alg, pk_name, pk_byte, pk_bit, ra);
    hx("ss=", s1, R->length_shared_secret);
    printf(" | avx2 return=%d ", rb);
    hx("ss=", s2, R->length_shared_secret);
    printf(" | ct_equal=%d ss_equal=%d | ct_equal_to_unmodified=%d | ct_and_ss_zero=%d\n",
           !memcmp(ct2, ct3, R->length_ciphertext), !memcmp(s1, s2, R->length_shared_secret),
           !memcmp(ct2, ct, R->length_ciphertext),
           all(ct2, R->length_ciphertext, 0) && all(s1, R->length_shared_secret, 0));
}

int main(void) {
    OQS_init();
    REF_OQS_init();
    OQS_randombytes_custom_algorithm(rng);
    REF_OQS_randombytes_custom_algorithm(rng);
    /* HQC: u takes ceil(N/8) bytes; the high bits of the last byte of u (and of s in the pk) are padding. */
    probe("HQC-1", 2208, 7, "u.padding.b7", 32 + 2208, 7, "s.padding.b7");
    probe("HQC-3", 4481, 7, "u.padding.b7", 32 + 4481, 7, "s.padding.b7");
    probe("HQC-5", 7204, 7, "u.padding.b7", 32 + 7204, 7, "s.padding.b7");
    /* 6960119: 1547 ciphertext bits (3 used bits in the last byte); pk rows of 5413 bits. */
    probe("Classic-McEliece-6960119", 193, 7, "padding.b7", 676, 5, "row0.padding.b5");
    probe("Classic-McEliece-6960119f", 193, 3, "padding.b3", 676, 5, "row0.padding.b5");
    return 0;
}
