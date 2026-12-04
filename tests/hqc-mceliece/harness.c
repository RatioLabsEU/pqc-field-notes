/*
 * HQC and Classic McEliece, reference variant against AVX2.
 * Shared core: deterministic generator (ChaCha20) and comparison engine.
 *
 * For each iteration `it` (A = reference, B = AVX2):
 *   (b) keypair of A and of B with the same stream (seed, it, PHASE_KEYPAIR): same pk, sk and return code;
 *       encapsulation by A with pkA and by B with pkB with the same stream (seed, it, PHASE_ENCAPS): same ct and ss;
 *       same number of random bytes consumed; each one decapsulating its own output gives the encapsulated ss.
 *   (c) cross: B decapsulates (ctA, skA) and A decapsulates (ctB, skB); they must give ssA and ssB.
 *   (d) modified: ctA with one bit flipped (fixed positions per segment + 2 random ones), decapsulated by A and by B
 *       with skA: the secret and the return code must be identical; it also counts whether it equals ssA
 *       (that would mean accepting a modified ciphertext).
 *   Extra: pkA with one bit flipped (padding bits included) and encapsulation by A and by B with the same stream
 *       (seed, it, PHASE_ENCAPS_PK_MODIFIED + k): identical ct, ss and return code.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include "harness.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

/* ------------------------------------------------------------------ ChaCha20 */

static uint32_t g_key[8];
static uint32_t g_counter;
static uint8_t g_block[64];
static size_t g_pos = 64;
static size_t g_consumed;

#define ROTL32(a, b) (((a) << (b)) | ((a) >> (32 - (b))))
#define QR(a, b, c, d)                                                                                  \
    do {                                                                                                \
        a += b; d ^= a; d = ROTL32(d, 16);                                                              \
        c += d; b ^= c; b = ROTL32(b, 12);                                                              \
        a += b; d ^= a; d = ROTL32(d, 8);                                                               \
        c += d; b ^= c; b = ROTL32(b, 7);                                                               \
    } while (0)

static uint32_t le32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static void chacha_block(void) {
    uint32_t in[16], x[16];
    in[0] = 0x61707865; in[1] = 0x3320646e; in[2] = 0x79622d32; in[3] = 0x6b206574;
    for (int i = 0; i < 8; i++) in[4 + i] = g_key[i];
    in[12] = g_counter++;
    in[13] = in[14] = in[15] = 0;
    memcpy(x, in, sizeof x);
    for (int i = 0; i < 10; i++) {
        QR(x[0], x[4], x[8], x[12]); QR(x[1], x[5], x[9], x[13]);
        QR(x[2], x[6], x[10], x[14]); QR(x[3], x[7], x[11], x[15]);
        QR(x[0], x[5], x[10], x[15]); QR(x[1], x[6], x[11], x[12]);
        QR(x[2], x[7], x[8], x[13]); QR(x[3], x[4], x[9], x[14]);
    }
    for (int i = 0; i < 16; i++) {
        uint32_t v = x[i] + in[i];
        g_block[4 * i] = (uint8_t)v; g_block[4 * i + 1] = (uint8_t)(v >> 8);
        g_block[4 * i + 2] = (uint8_t)(v >> 16); g_block[4 * i + 3] = (uint8_t)(v >> 24);
    }
    g_pos = 0;
}

void drbg_set(uint64_t seed, uint64_t iteration, uint32_t phase) {
    uint8_t k[32];
    for (int i = 0; i < 8; i++) k[i] = (uint8_t)(seed >> (8 * i));
    for (int i = 0; i < 8; i++) k[8 + i] = (uint8_t)(iteration >> (8 * i));
    for (int i = 0; i < 4; i++) k[16 + i] = (uint8_t)(phase >> (8 * i));
    memcpy(k + 20, "veta5-hqcmce", 12); /* fixed label: changing it changes every key and ciphertext generated */
    for (int i = 0; i < 8; i++) g_key[i] = le32(k + 4 * i);
    g_counter = 0;
    g_pos = 64;
    g_consumed = 0;
}

void drbg_bytes(uint8_t *out, size_t n) {
    g_consumed += n;
    while (n > 0) {
        if (g_pos == 64) chacha_block();
        size_t t = 64 - g_pos;
        if (t > n) t = n;
        memcpy(out, g_block + g_pos, t);
        g_pos += t; out += t; n -= t;
    }
}

size_t drbg_consumed(void) { return g_consumed; }

/* ------------------------------------------------------------------ reports */

#define MAX_DETAILS 40
static unsigned g_details;

static void hexdump(FILE *f, const uint8_t *x, size_t n) {
    for (size_t i = 0; i < n; i++) fprintf(f, "%02x", x[i]);
}

/* Compares and, if they differ, writes one line with everything needed to reproduce it. */
static int compare(FILE *log, const char *origin, const params_t *p, const char *test, const char *field,
                   uint64_t seed, unsigned long long it, const char *extra,
                   const uint8_t *a, const uint8_t *b, size_t n) {
    if (memcmp(a, b, n) == 0) return 0;
    size_t first = 0, differing = 0;
    for (size_t i = 0; i < n; i++) {
        if (a[i] != b[i]) {
            if (differing == 0) first = i;
            differing++;
        }
    }
    if (g_details < MAX_DETAILS) {
        size_t m = n - first < 16 ? n - first : 16;
        fprintf(log, "DISCREPANCY origin=%s scheme=%s test=%s field=%s seed=%llu iteration=%llu %s "
                     "first_byte=%zu differing_bytes=%zu ref=",
                origin, p->scheme, test, field, (unsigned long long)seed, it, extra ? extra : "",
                first, differing);
        hexdump(log, a + first, m);
        fprintf(log, " avx2=");
        hexdump(log, b + first, m);
        fprintf(log, "\n");
        fflush(log);
    }
    g_details++;
    return 1;
}

static int compare_rc(FILE *log, const char *origin, const params_t *p, const char *test, uint64_t seed,
                      unsigned long long it, const char *extra, int ra, int rb) {
    if (ra == rb) return 0;
    if (g_details < MAX_DETAILS) {
        fprintf(log, "DISCREPANCY origin=%s scheme=%s test=%s field=return seed=%llu iteration=%llu %s ref=%d avx2=%d\n",
                origin, p->scheme, test, (unsigned long long)seed, it, extra ? extra : "", ra, rb);
        fflush(log);
    }
    g_details++;
    return 1;
}

/* ------------------------------------------------------------------ positions */

typedef struct {
    char name[40];
    size_t bit; /* bit index: byte*8 + bit within the byte */
} position_t;

#define MAX_POS 32

static void pos_add(position_t *v, int *n, const char *name, size_t byte, unsigned bit) {
    if (*n >= MAX_POS) return;
    snprintf(v[*n].name, sizeof v[*n].name, "%s", name);
    v[*n].bit = byte * 8 + bit;
    (*n)++;
}

/* Fixed positions in the ciphertext. */
static int positions_ct(const params_t *p, position_t *v) {
    int n = 0;
    size_t L = p->ct_len;
    pos_add(v, &n, "start.b0", 0, 0);
    pos_add(v, &n, "start.b7", 0, 7);
    pos_add(v, &n, "middle.b0", L / 2, 0);
    pos_add(v, &n, "end.b0", L - 1, 0);
    pos_add(v, &n, "end.b7", L - 1, 7);
    if (p->family == FAMILY_HQC) {
        size_t un = (p->hqc_n + 7) / 8;          /* bytes of u */
        size_t vn = L - un - 16;                  /* bytes of v */
        unsigned used = p->hqc_n % 8;             /* bits used in the last byte of u (0 = all of them) */
        char nm[40];
        pos_add(v, &n, "u.last_used", un - 1, used ? used - 1 : 7);
        if (used) {
            for (unsigned b = used; b < 8; b++) {
                snprintf(nm, sizeof nm, "u.padding.b%u", b);
                pos_add(v, &n, nm, un - 1, b);
            }
        }
        pos_add(v, &n, "v.start.b0", un, 0);
        pos_add(v, &n, "v.end.b7", un + vn - 1, 7);
        pos_add(v, &n, "salt.start.b0", L - 16, 0);
        pos_add(v, &n, "salt.middle.b3", L - 8, 3);
        pos_add(v, &n, "salt.end.b7", L - 1, 7);
    } else {
        unsigned used = p->mce_nrows % 8;
        char nm[40];
        if (used) {
            pos_add(v, &n, "end.last_used", L - 1, used - 1);
            for (unsigned b = used; b < 8; b++) {
                snprintf(nm, sizeof nm, "padding.b%u", b);
                pos_add(v, &n, nm, L - 1, b);
            }
        }
    }
    return n;
}

/* Fixed positions in the public key (extra test). */
static int positions_pk(const params_t *p, position_t *v) {
    int n = 0;
    char nm[40];
    if (p->family == FAMILY_HQC) {
        size_t un = (p->hqc_n + 7) / 8;
        unsigned used = p->hqc_n % 8;
        pos_add(v, &n, "pk.seed.b0", 0, 0);
        pos_add(v, &n, "pk.s.start.b0", 32, 0);
        pos_add(v, &n, "pk.s.last_used", 32 + un - 1, used ? used - 1 : 7);
        if (used) {
            for (unsigned b = used; b < 8; b++) {
                snprintf(nm, sizeof nm, "pk.s.padding.b%u", b);
                pos_add(v, &n, nm, 32 + un - 1, b);
            }
        }
    } else {
        size_t row = (p->mce_ncols + 7) / 8;
        unsigned used = p->mce_ncols % 8;
        pos_add(v, &n, "pk.start.b0", 0, 0);
        pos_add(v, &n, "pk.middle.b0", p->pk_len / 2, 0);
        pos_add(v, &n, "pk.end.b0", p->pk_len - 1, 0);
        if (used) {
            pos_add(v, &n, "pk.row0.padding", row - 1, used);
            pos_add(v, &n, "pk.lastrow.padding.b7", p->pk_len - 1, 7);
        }
    }
    return n;
}

/* ------------------------------------------------------------------ engine */

static double now(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec + 1e-9 * (double)t.tv_nsec;
}

void run_tests(const char *origin, const params_t *p, const variant_t *A, const variant_t *B,
               uint64_t seed, unsigned long long from, unsigned long long n,
               FILE *log, result_t *r) {
    memset(r, 0, sizeof *r);
    g_details = 0;
    uint8_t *pkA = malloc(p->pk_len), *pkB = malloc(p->pk_len), *pk2 = malloc(p->pk_len);
    uint8_t *skA = malloc(p->sk_len), *skB = malloc(p->sk_len);
    uint8_t *ctA = malloc(p->ct_len), *ctB = malloc(p->ct_len), *ct2 = malloc(p->ct_len), *ct3 = malloc(p->ct_len);
    uint8_t ssA[64], ssB[64], s1[64], s2[64];
    if (!pkA || !pkB || !pk2 || !skA || !skB || !ctA || !ctB || !ct2 || !ct3 || p->ss_len > 64) {
        fprintf(stderr, "out of memory\n");
        exit(2);
    }
    position_t pc[MAX_POS], pp[MAX_POS];
    int npc = positions_ct(p, pc), npp = positions_pk(p, pp);
    char extra[192];

    double t0 = now();
    for (unsigned long long it = from; it < from + n; it++) {
        int ra, rb;
        size_t ca, cb;

        /* (b) key generation */
        drbg_set(seed, it, PHASE_KEYPAIR);
        ra = A->keypair(A->ctx, pkA, skA);
        ca = drbg_consumed();
        drbg_set(seed, it, PHASE_KEYPAIR);
        rb = B->keypair(B->ctx, pkB, skB);
        cb = drbg_consumed();
        {
            int d = 0;
            d |= compare_rc(log, origin, p, "keypair", seed, it, NULL, ra, rb);
            r->rc_differ += (ra != rb);
            d |= compare(log, origin, p, "keypair", "pk", seed, it, NULL, pkA, pkB, p->pk_len);
            d |= compare(log, origin, p, "keypair", "sk", seed, it, NULL, skA, skB, p->sk_len);
            if (ca != cb) {
                snprintf(extra, sizeof extra, "rand_ref=%zu rand_avx2=%zu", ca, cb);
                fprintf(log, "DISCREPANCY origin=%s scheme=%s test=keypair field=randomness seed=%llu iteration=%llu %s\n",
                        origin, p->scheme, (unsigned long long)seed, it, extra);
                r->rng_diff++;
            }
            r->keypair_diff += d;
        }

        /* (b) encapsulation */
        drbg_set(seed, it, PHASE_ENCAPS);
        ra = A->enc(A->ctx, ctA, ssA, pkA);
        ca = drbg_consumed();
        drbg_set(seed, it, PHASE_ENCAPS);
        rb = B->enc(B->ctx, ctB, ssB, pkB);
        cb = drbg_consumed();
        {
            int d = 0;
            d |= compare_rc(log, origin, p, "encaps", seed, it, NULL, ra, rb);
            r->rc_differ += (ra != rb);
            d |= compare(log, origin, p, "encaps", "ct", seed, it, NULL, ctA, ctB, p->ct_len);
            d |= compare(log, origin, p, "encaps", "ss", seed, it, NULL, ssA, ssB, p->ss_len);
            if (ca != cb) {
                snprintf(extra, sizeof extra, "rand_ref=%zu rand_avx2=%zu", ca, cb);
                fprintf(log, "DISCREPANCY origin=%s scheme=%s test=encaps field=randomness seed=%llu iteration=%llu %s\n",
                        origin, p->scheme, (unsigned long long)seed, it, extra);
                r->rng_diff++;
            }
            r->enc_diff += d;
        }

        /* (b) each variant decapsulates its own ciphertext */
        ra = A->dec(A->ctx, s1, ctA, skA);
        rb = B->dec(B->ctx, s2, ctB, skB);
        if (ra != 0 || memcmp(s1, ssA, p->ss_len) != 0) {
            fprintf(log, "FAILURE origin=%s scheme=%s test=decaps_own variant=ref seed=%llu iteration=%llu return=%d\n",
                    origin, p->scheme, (unsigned long long)seed, it, ra);
            r->dec_failure++;
        }
        if (rb != 0 || memcmp(s2, ssB, p->ss_len) != 0) {
            fprintf(log, "FAILURE origin=%s scheme=%s test=decaps_own variant=avx2 seed=%llu iteration=%llu return=%d\n",
                    origin, p->scheme, (unsigned long long)seed, it, rb);
            r->dec_failure++;
        }
        r->dec_diff += compare(log, origin, p, "decaps_own", "ss", seed, it, NULL, s1, s2, p->ss_len);

        /* (c) cross: what one variant produced is decapsulated by the other */
        ra = B->dec(B->ctx, s1, ctA, skA); /* avx2 decapsulates the ref output */
        rb = A->dec(A->ctx, s2, ctB, skB); /* ref decapsulates the avx2 output */
        r->cross_n += 2;
        {
            int d1 = (ra != 0) | compare(log, origin, p, "cross_avx2_decaps_ref", "ss", seed, it, NULL, ssA, s1, p->ss_len);
            int d2 = (rb != 0) | compare(log, origin, p, "cross_ref_decaps_avx2", "ss", seed, it, NULL, ssB, s2, p->ss_len);
            if (ra != 0 || rb != 0)
                fprintf(log, "DISCREPANCY origin=%s scheme=%s test=cross field=return seed=%llu iteration=%llu avx2(ctA)=%d ref(ctB)=%d\n",
                        origin, p->scheme, (unsigned long long)seed, it, ra, rb);
            r->cross_diff += d1 + d2;
        }

        /* (d) modified ciphertext: fixed positions + 2 random ones */
        {
            position_t list[MAX_POS + 2];
            int nl = npc;
            memcpy(list, pc, sizeof(position_t) * (size_t)npc);
            uint8_t rnd[16];
            drbg_set(seed, it, PHASE_POSITIONS);
            drbg_bytes(rnd, sizeof rnd);
            for (int k = 0; k < 2; k++) {
                uint64_t x = 0;
                for (int j = 0; j < 8; j++) x |= (uint64_t)rnd[8 * k + j] << (8 * j);
                snprintf(list[nl].name, sizeof list[nl].name, "random%d", k);
                list[nl].bit = (size_t)(x % ((uint64_t)p->ct_len * 8));
                nl++;
            }
            for (int k = 0; k < nl; k++) {
                memcpy(ct2, ctA, p->ct_len);
                ct2[list[k].bit / 8] ^= (uint8_t)(1u << (list[k].bit % 8));
                ra = A->dec(A->ctx, s1, ct2, skA);
                rb = B->dec(B->ctx, s2, ct2, skA);
                snprintf(extra, sizeof extra, "position=%.39s byte=%zu bit=%zu", list[k].name, list[k].bit / 8, list[k].bit % 8);
                int d = compare_rc(log, origin, p, "ct_modified", seed, it, extra, ra, rb);
                r->rc_differ += (ra != rb);
                d |= compare(log, origin, p, "ct_modified", "ss", seed, it, extra, s1, s2, p->ss_len);
                r->modified_n++;
                r->modified_diff += d;
                if (memcmp(s1, ssA, p->ss_len) == 0 || memcmp(s2, ssA, p->ss_len) == 0) {
                    fprintf(log, "ACCEPTED origin=%s scheme=%s test=ct_modified seed=%llu iteration=%llu %s ref_equal=%d avx2_equal=%d\n",
                            origin, p->scheme, (unsigned long long)seed, it, extra,
                            memcmp(s1, ssA, p->ss_len) == 0, memcmp(s2, ssA, p->ss_len) == 0);
                    r->modified_accepted++;
                }
            }
        }

        /* Extra: modified public key and encapsulation by both variants */
        for (int k = 0; k < npp; k++) {
            memcpy(pk2, pkA, p->pk_len);
            pk2[pp[k].bit / 8] ^= (uint8_t)(1u << (pp[k].bit % 8));
            drbg_set(seed, it, PHASE_ENCAPS_PK_MODIFIED + (uint32_t)k);
            ra = A->enc(A->ctx, ct2, s1, pk2);
            drbg_set(seed, it, PHASE_ENCAPS_PK_MODIFIED + (uint32_t)k);
            rb = B->enc(B->ctx, ct3, s2, pk2);
            snprintf(extra, sizeof extra, "position=%.39s byte=%zu bit=%zu", pp[k].name, pp[k].bit / 8, pp[k].bit % 8);
            int d = compare_rc(log, origin, p, "pk_modified", seed, it, extra, ra, rb);
            r->rc_differ += (ra != rb);
            d |= compare(log, origin, p, "pk_modified", "ct", seed, it, extra, ct2, ct3, p->ct_len);
            d |= compare(log, origin, p, "pk_modified", "ss", seed, it, extra, s1, s2, p->ss_len);
            r->pk_modified_n++;
            r->pk_modified_diff += d;
        }

        r->iterations++;
        if (n >= 10 && ((it - from + 1) % (n / 10) == 0)) {
            fprintf(stderr, "  %s %s: %llu/%llu (%.0f s)\n", origin, p->scheme, it - from + 1, n, now() - t0);
        }
    }
    r->seconds = now() - t0;
    if (g_details > MAX_DETAILS)
        fprintf(log, "(%u more discrepancies, not detailed)\n", g_details - MAX_DETAILS);
    free(pkA); free(pkB); free(pk2); free(skA); free(skB); free(ctA); free(ctB); free(ct2); free(ct3);
}

void print_summary(FILE *f, const char *origin, const params_t *p, const variant_t *A, const variant_t *B,
                   uint64_t seed, unsigned long long from, const result_t *r) {
    unsigned long long total = r->keypair_diff + r->enc_diff + r->rng_diff + r->dec_failure + r->dec_diff +
                               r->cross_diff + r->modified_diff + r->modified_accepted + r->pk_modified_diff;
    fprintf(f, "SUMMARY origin=%s scheme=%s A=%s B=%s seed=%llu from=%llu iterations=%llu | "
               "keypair_diff=%llu encaps_diff=%llu rand_diff=%llu decaps_failures=%llu decaps_diff=%llu | "
               "cross=%llu cross_diff=%llu | ct_modified=%llu modified_diff=%llu modified_accepted=%llu | "
               "pk_modified=%llu pk_modified_diff=%llu | return_codes_differ=%llu | DISCREPANCIES_TOTAL=%llu | %.1f s\n",
            origin, p->scheme, A->name, B->name, (unsigned long long)seed, from, r->iterations,
            r->keypair_diff, r->enc_diff, r->rng_diff, r->dec_failure, r->dec_diff,
            r->cross_n, r->cross_diff, r->modified_n, r->modified_diff, r->modified_accepted,
            r->pk_modified_n, r->pk_modified_diff, r->rc_differ, total, r->seconds);
    fflush(f);
}
