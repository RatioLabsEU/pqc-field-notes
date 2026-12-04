/*
 * HQC and Classic McEliece, reference variant against AVX2.
 * Shared core: deterministic generator and comparison engine.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#ifndef HQCMCE_HARNESS_H
#define HQCMCE_HARNESS_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

/* ---- Deterministic generator (ChaCha20) ----
 * 32-byte key = seed (8, LE) || iteration (8, LE) || phase (4, LE) || "veta5-hqcmce" (a fixed 12-byte label).
 * Zero nonce, counter from 0. The same (seed, iteration, phase) always gives the same stream. */
void drbg_set(uint64_t seed, uint64_t iteration, uint32_t phase);
void drbg_bytes(uint8_t *out, size_t n);
size_t drbg_consumed(void);

enum {
    PHASE_KEYPAIR = 1,
    PHASE_ENCAPS = 2,
    PHASE_POSITIONS = 3,   /* chooses the random positions of the bits to flip */
    PHASE_ENCAPS_PK_MODIFIED = 0x100 /* + index of the modification */
};

/* ---- One variant (reference or AVX2) ---- */
typedef struct {
    const char *name;
    void *ctx;
    int (*keypair)(void *ctx, uint8_t *pk, uint8_t *sk);
    int (*enc)(void *ctx, uint8_t *ct, uint8_t *ss, const uint8_t *pk);
    int (*dec)(void *ctx, uint8_t *ss, const uint8_t *ct, const uint8_t *sk);
} variant_t;

enum { FAMILY_HQC = 0, FAMILY_MCELIECE = 1 };

typedef struct {
    const char *scheme;
    int family;
    size_t pk_len, sk_len, ct_len, ss_len;
    /* HQC: ct = u (VEC_N bytes) || v (VEC_N1N2 bytes) || salt (16); pk = seed (32) || s (VEC_N bytes) */
    unsigned hqc_n;          /* PARAM_N */
    /* McEliece: PK_NROWS = m·t (bits of the ciphertext), PK_NCOLS = n − m·t */
    unsigned mce_nrows, mce_ncols;
} params_t;

typedef struct {
    unsigned long long iterations;
    unsigned long long keypair_diff, enc_diff, rng_diff, dec_failure, dec_diff;
    unsigned long long cross_n, cross_diff;
    unsigned long long modified_n, modified_diff, modified_accepted;
    unsigned long long pk_modified_n, pk_modified_diff;
    unsigned long long rc_differ;
    double seconds;
} result_t;

/* Runs the tests (b) differential, (c) cross, (d) modified ciphertext and the extra test with a modified public
 * key, from iteration `from` for `n` iterations.
 * A is the reference, B the AVX2 variant. Writes every discrepancy with its seed and iteration. */
void run_tests(const char *origin, const params_t *p, const variant_t *A, const variant_t *B,
               uint64_t seed, unsigned long long from, unsigned long long n,
               FILE *log, result_t *r);

void print_summary(FILE *f, const char *origin, const params_t *p, const variant_t *A, const variant_t *B,
                   uint64_t seed, unsigned long long from, const result_t *r);

#endif
