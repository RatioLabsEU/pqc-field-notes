/* Shared harness that runs the Wycheproof ML-DSA SIGNING vectors (mldsa_NN_sign_seed_test.json and
 * mldsa_NN_sign_noseed_test.json, commit 65ca494727a5) against a library written in C or C++.
 *
 * Input: the text written by sign_to_text.py, one line per vector:
 *     origin|tcId|result|flags|key|pk|msg|ctx|mu|rnd|sig|comment
 *
 * Each adapter defines:
 *     const char* lib_name(void);
 *     void lib_init(int argc, char** argv);           (argv[3...] are the adapter's own arguments)
 *     int  lib_sign(int p, const vector_t* v, output_t* s);
 * p is 44, 65 or 87. lib_sign imports the key (seed or expanded key, depending on v->seed), signs and returns:
 *     SIGNED            the library returned a signature (in s->sig; s->randomized = 1 if the library chose its own
 *                       rnd, so the signature cannot be compared byte for byte)
 *     REJECTED          the library rejected the key, the context or the operation (reason in s->reason)
 *     ADAPTER_REJECTED  the interface cannot even take the input (for example, the seed length is not a parameter,
 *                       or the context length is passed in one byte): the adapter does not call the library. Counted
 *                       separately, never as a correct rejection by the library.
 *     NO_INTERFACE      the public interface does not offer what the vector needs (expanded key, external mu, rnd...)
 * If the library returns the public key it derives from the private key, the adapter puts it in s->pk and the harness
 * compares it with the one in the vector.
 *
 * How each vector is classified:
 *   valid   + deterministic signature equal to the expected one  -> match
 *   valid   + deterministic signature that differs                -> "signature differs" (a different result)
 *   valid   + signature with the library's own rnd                -> "random": not compared; verified separately
 *   valid   + rejection (by the library or by the adapter)        -> "valid rejected" (rejects what it should accept)
 *   invalid + signature                                           -> "INVALID ACCEPTED" (accepts what it should reject)
 *   invalid + rejection by the library                            -> correct
 *   invalid + rejection by the adapter                            -> "rejected by the adapter" (not counted as correct)
 *   any     + no interface                                        -> "no interface"
 *
 * Environment variables:
 *   MODE=mu         sign with external mu every vector that carries mu (not only the "Internal" ones).
 *   CROSS_FILE=<f>  append every signature produced to <f>, to be verified afterwards with another library
 *                   (cross_verify.c). Format: origin|tcId|result|pk|msg|ctx|mu|sig|note  (msg "-" if external mu
 *                   was signed).
 *
 * Usage:  <program> <vectors .txt> <44|65|87> [adapter arguments]
 * At the end it prints one summary line per file; the lines that start with two spaces are vectors with a
 * discrepancy, without an interface, or invalid and rejected (with the reason), to be grouped afterwards.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#ifndef SIGN_HARNESS_H
#define SIGN_HARNESS_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SH_MAXB 70000

typedef struct {
    int seed;                     /* 1: the key is the seed xi (sign_seed files); 0: expanded private key */
    const uint8_t* key; size_t nkey;
    const uint8_t* pk; size_t npk;
    int has_msg; const uint8_t* msg; size_t nmsg;   /* has_msg = 0 in the "Internal" vectors (mu only) */
    int has_ctx; const uint8_t* ctx; size_t nctx;   /* has_ctx = 0: the vector carries no ctx (empty context) */
    const uint8_t* mu; size_t nmu;
    const uint8_t* rnd; size_t nrnd;                 /* nrnd = 0: deterministic signing, rnd = 32 zero bytes */
    int use_mu;                                      /* 1: sign mu (64 bytes) with the external-mu interface */
} vector_t;

enum { SIGNED = 0, REJECTED = 1, NO_INTERFACE = 2, ADAPTER_REJECTED = 3 };

typedef struct {
    uint8_t sig[8192]; size_t nsig;
    int randomized;
    uint8_t pk[4096]; size_t npk;
    char reason[512];
} output_t;

const char* lib_name(void);
void lib_init(int argc, char** argv);
int lib_sign(int p, const vector_t* v, output_t* s);

static const uint8_t SH_ZEROS[32] = {0};

static int sh_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static size_t sh_unhex(const char* s, uint8_t* out)
{
    size_t n = 0;
    while (s[0] && s[1] && n < SH_MAXB) {
        int a = sh_val(s[0]), b = sh_val(s[1]);
        if (a < 0 || b < 0) break;
        out[n++] = (uint8_t)(a * 16 + b);
        s += 2;
    }
    return n;
}
static void sh_write_hex(FILE* f, const uint8_t* b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) fprintf(f, "%02x", b[i]);
}

int main(int argc, char** argv)
{
    static char line[400000];
    static uint8_t key[SH_MAXB], pk[SH_MAXB], msg[SH_MAXB], ctx[SH_MAXB], mu[SH_MAXB], rnd[SH_MAXB], expected[SH_MAXB];
    static output_t s;
    FILE* f = argc > 2 ? fopen(argv[1], "r") : NULL;
    int p = argc > 2 ? atoi(argv[2]) : 0;
    const char* mode = getenv("MODE") ? getenv("MODE") : "message";
    FILE* cross = getenv("CROSS_FILE") ? fopen(getenv("CROSS_FILE"), "a") : NULL;
    char origin[16] = "";
    long total = 0, valid = 0, invalid = 0, match = 0, randomized = 0, inv_accepted = 0, val_rejected = 0,
         different = 0, pk_different = 0, pk_compared = 0, adapter_rejected = 0, no_interface = 0;

    if (f == NULL || (p != 44 && p != 65 && p != 87)) {
        printf("usage: program <vectors .txt> <44|65|87> [adapter arguments]\n");
        return 2;
    }
    lib_init(argc, argv);
    while (fgets(line, sizeof(line), f)) {
        char* c[12];
        char* q = line;
        int i, r, is_valid;
        vector_t v;
        size_t nexpected;
        line[strcspn(line, "\r\n")] = 0;
        for (i = 0; i < 12; i++) {
            c[i] = q;
            if (i < 11) { q = strchr(q, '|'); if (q == NULL) break; *q++ = 0; }
        }
        if (i < 11) continue;
        memset(&v, 0, sizeof(v));
        snprintf(origin, sizeof(origin), "%s", c[0]);
        v.seed = strcmp(c[0], "seed") == 0;
        v.key = key; v.nkey = sh_unhex(c[4], key);
        v.pk = pk; v.npk = sh_unhex(c[5], pk);
        v.has_msg = strcmp(c[6], "-") != 0; v.msg = msg; v.nmsg = v.has_msg ? sh_unhex(c[6], msg) : 0;
        v.has_ctx = strcmp(c[7], "-") != 0; v.ctx = ctx; v.nctx = v.has_ctx ? sh_unhex(c[7], ctx) : 0;
        v.mu = mu; v.nmu = sh_unhex(c[8], mu);
        v.rnd = rnd; v.nrnd = sh_unhex(c[9], rnd);
        nexpected = sh_unhex(c[10], expected);
        v.use_mu = !v.has_msg || (strcmp(mode, "mu") == 0 && v.nmu == 64);
        is_valid = strcmp(c[2], "valid") == 0;

        memset(&s, 0, sizeof(s));
        r = lib_sign(p, &v, &s);
        if (r == NO_INTERFACE) {
            no_interface++;
            /* without the vector comment, so that the lines group by flags and reason */
            printf("  no interface         [%s] %s | %s\n", c[0], c[3], s.reason);
            continue;
        }
        total++;
        if (is_valid) valid++; else invalid++;
        if (r == SIGNED && s.npk > 0 && v.npk > 0) {
            pk_compared++;
            if (s.npk != v.npk || memcmp(s.pk, v.pk, v.npk) != 0) {
                pk_different++;
                printf("  public key differs [%s] tcId=%s %s | %s\n", c[0], c[1], c[3], c[11]);
            }
        }
        if (r == SIGNED && cross != NULL) {
            fprintf(cross, "%s|%s|%s|", c[0], c[1], c[2]);
            sh_write_hex(cross, v.pk, v.npk);
            fputc('|', cross);
            if (v.use_mu) fputc('-', cross); else sh_write_hex(cross, v.msg, v.nmsg);
            fputc('|', cross);
            sh_write_hex(cross, v.ctx, v.nctx);
            fputc('|', cross);
            sh_write_hex(cross, v.mu, v.nmu);
            fputc('|', cross);
            sh_write_hex(cross, s.sig, s.nsig);
            fprintf(cross, "|%s %s ML-DSA-%d %s %s\n", lib_name(), s.randomized ? "random" : "deterministic", p,
                    c[3], c[11]);
        }
        if (is_valid) {
            if (r == SIGNED && s.randomized) randomized++;
            else if (r == SIGNED && s.nsig == nexpected && memcmp(s.sig, expected, nexpected) == 0) match++;
            else if (r == SIGNED) {
                size_t k = 0;
                while (k < s.nsig && k < nexpected && s.sig[k] == expected[k]) k++;
                different++;
                printf("  signature differs    [%s] tcId=%s %s | %s | length %zu (expected %zu), first differing byte %zu\n",
                       c[0], c[1], c[3], c[11], s.nsig, nexpected, k);
            } else {
                val_rejected++;
                printf("  valid rejected       [%s] tcId=%s %s | %s | %s%s\n", c[0], c[1], c[3], c[11],
                       r == ADAPTER_REJECTED ? "(adapter) " : "", s.reason);
            }
        } else {
            if (r == SIGNED) {
                inv_accepted++;
                printf("  INVALID ACCEPTED     [%s] tcId=%s %s | %s | signature of %zu bytes\n", c[0], c[1], c[3], c[11],
                       s.nsig);
            } else if (r == ADAPTER_REJECTED) {
                adapter_rejected++;
                printf("  rejected by the adapter [%s] %s | %s | %s\n", c[0], c[3], c[11], s.reason);
            } else {
                printf("  invalid rejected     [%s] %s | %s | %s\n", c[0], c[3], c[11], s.reason);
            }
        }
    }
    printf("%-32s ML-DSA-%d %-9s %-7s vectors=%ld (valid %ld, invalid %ld)  match=%ld  random=%ld  "
           "INVALID ACCEPTED=%ld  valid rejected=%ld  different signatures=%ld  pk differs=%ld/%ld  "
           "rejected by the adapter=%ld  no interface=%ld\n",
           lib_name(), p, origin, mode, total, valid, invalid, match, randomized, inv_accepted, val_rejected,
           different, pk_different, pk_compared, adapter_rejected, no_interface);
    if (cross) fclose(cross);
    return inv_accepted > 0 || val_rejected > 0 || different > 0 || pk_different > 0;
}

#endif
