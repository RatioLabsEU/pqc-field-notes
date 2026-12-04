/* leancrypto (1.9.1) adapter for sign_harness.h. Documented public interface (lc_dilithium.h, lc_rng.h):
 *   lc_dilithium_keypair_from_seed(pk, sk, seed, seedlen, type): key from the seed ("must be exactly 32 bytes").
 *   lc_dilithium_sk_load(sk, buf, len): expanded private key; it picks the parameter set from the length (the adapter
 *     checks that it is the one of the file; if not, it counts as a rejection).
 *   lc_dilithium_sign_ctx(sig, ctx, m, mlen, sk, rng_ctx): "when pointer is non-NULL, perform a randomized signing.
 *     Otherwise use deterministic signing". Context with lc_dilithium_ctx_userctx; external mu with
 *     lc_dilithium_ctx_external_mu (the message may then be NULL).
 *   If the vector has an rnd, signing is done in randomized mode with a generator of our own (struct lc_rng of
 *     lc_rng.h, public) that hands out that rnd; the adapter checks that signing asked exactly once for 32 bytes.
 * All of them return 0 on success and < 0 on error.
 * With the default configuration (debug=true) the library writes "Error -22 at ..." to stdout on every rejection;
 * run.sh removes those lines from the summary and counts them separately.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <leancrypto/lc_dilithium.h>
#include <leancrypto/lc_init.h>
#include <leancrypto/lc_rng.h>
#include "sign_harness.h"

static const uint8_t* armed_rnd = NULL;
static int requests = 0, served = 0;
static int rng_generate(void* state, const uint8_t* addtl, size_t naddtl, uint8_t* out, size_t n)
{
    (void)state; (void)addtl; (void)naddtl;
    requests++;
    if (armed_rnd != NULL && n == 32) { memcpy(out, armed_rnd, 32); served++; armed_rnd = NULL; return 0; }
    return -1; /* only one request for 32 bytes is expected */
}
static int rng_seed(void* e, const uint8_t* s, size_t ns, const uint8_t* p, size_t np)
{
    (void)e; (void)s; (void)ns; (void)p; (void)np;
    return 0;
}
static void rng_zero(void* e) { (void)e; }
static const struct lc_rng FIXED_RNG = { .generate = rng_generate, .seed = rng_seed, .zero = rng_zero, .algorithm_type = 0 };

static enum lc_dilithium_type type_of(int p) { return p == 44 ? LC_DILITHIUM_44 : p == 65 ? LC_DILITHIUM_65 : LC_DILITHIUM_87; }

const char* lib_name(void)
{
    static char n[80];
    snprintf(n, sizeof(n), "%s", getenv("LC_NAME") ? getenv("LC_NAME") : "leancrypto");
    return n;
}
void lib_init(int argc, char** argv)
{
    (void)argc; (void)argv;
    if (lc_init(0) != 0) { printf("lc_init failed\n"); exit(2); }
}

static struct lc_dilithium_pk PK;
static struct lc_dilithium_sk SK;
static struct lc_dilithium_sig SIG;

int lib_sign(int p, const vector_t* v, output_t* s)
{
    struct lc_dilithium_ctx* c = NULL;
    struct lc_rng_ctx rng = { .rng = &FIXED_RNG, .rng_state = NULL };
    uint8_t* ptr;
    size_t len;
    int e;

    if (v->seed) {
        e = lc_dilithium_keypair_from_seed(&PK, &SK, v->nkey ? v->key : SH_ZEROS, v->nkey, type_of(p));
        if (e != 0) { snprintf(s->reason, sizeof(s->reason), "lc_dilithium_keypair_from_seed %d", e); return REJECTED; }
        if (lc_dilithium_pk_ptr(&ptr, &len, &PK) == 0 && len <= sizeof(s->pk)) { memcpy(s->pk, ptr, len); s->npk = len; }
    } else {
        e = lc_dilithium_sk_load(&SK, v->nkey ? v->key : SH_ZEROS, v->nkey);
        if (e != 0) { snprintf(s->reason, sizeof(s->reason), "lc_dilithium_sk_load %d", e); return REJECTED; }
        if (lc_dilithium_sk_type(&SK) != type_of(p)) {
            snprintf(s->reason, sizeof(s->reason), "lc_dilithium_sk_load takes it as another parameter set");
            return REJECTED;
        }
    }
    /* A new context for every vector (lc_dilithium.h warns against reusing it with another key). */
    if (lc_dilithium_ctx_alloc(&c) != 0) { snprintf(s->reason, sizeof(s->reason), "lc_dilithium_ctx_alloc"); return REJECTED; }
    if (v->use_mu) lc_dilithium_ctx_external_mu(c, v->mu, v->nmu);
    else if (v->has_ctx) lc_dilithium_ctx_userctx(c, v->ctx, v->nctx);
    requests = served = 0;
    armed_rnd = v->nrnd == 32 ? v->rnd : NULL;
    e = lc_dilithium_sign_ctx(&SIG, c, v->use_mu ? NULL : v->msg, v->use_mu ? 0 : v->nmsg, &SK,
                              v->nrnd == 32 ? &rng : NULL);
    armed_rnd = NULL;
    lc_dilithium_ctx_zero_free(c);
    if (e != 0) { snprintf(s->reason, sizeof(s->reason), "lc_dilithium_sign_ctx %d", e); return REJECTED; }
    if (lc_dilithium_sig_ptr(&ptr, &len, &SIG) != 0 || len > sizeof(s->sig)) {
        snprintf(s->reason, sizeof(s->reason), "lc_dilithium_sig_ptr");
        return REJECTED;
    }
    memcpy(s->sig, ptr, len);
    s->nsig = len;
    if (v->nrnd == 32 && !(requests == 1 && served == 1)) {
        s->randomized = 1;
        printf("  (leancrypto: signing asked for randomness %d times; treated as random)\n", requests);
    }
    if (v->nrnd == 0 && requests != 0) printf("  (leancrypto: deterministic signing asked for randomness %d times)\n", requests);
    return SIGNED;
}
