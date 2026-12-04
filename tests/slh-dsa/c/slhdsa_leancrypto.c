/* leancrypto 1.9.1 adapter (tag v1.9.1) for slhdsa_harness.h.
 *
 * Only the six SHAKE parameter sets (leancrypto has no SLH-DSA with SHA2; the SHA2 sets count as "the parameter set is
 * not in the library").
 * Public interface: leancrypto/lc_sphincs.h and leancrypto/lc_rng.h.
 *   - Key generation: lc_sphincs_keypair(pk, sk, rng, type). lc_sphincs_keypair_from_seed always returns -EOPNOTSUPP
 *     ("FIPS 205 does not allow such a call"). The adapter passes its own generator, built with the public structures
 *     struct lc_rng / struct lc_rng_ctx, which returns SK.seed || SK.prf || PK.seed (the library asks for 3n bytes at
 *     once, sphincs_keygen.c, lc_sphincs_keypair_nocheck).
 *   - Signing: lc_sphincs_sign_ctx(sig, ctx, m, sk, rng): rng = NULL is deterministic signing ("Otherwise use
 *     deterministic signing"); with rng, the library asks for n bytes of additional randomness and the generator
 *     returns the addrnd of the vector, so every signature is compared byte by byte. The user context goes with
 *     lc_sphincs_ctx_userctx, the internal interface with lc_sphincs_ctx_internal and HashSLH-DSA with
 *     lc_sphincs_ctx_hash (and then the "message" is PH(M)).
 *   - Verification: lc_sphincs_verify_ctx: "0 if signature could be verified correctly and -EBADMSG when signature
 *     cannot be verified, < 0 on other errors".
 *   - Keys are loaded with lc_sphincs_sk_load / lc_sphincs_pk_load, which choose the parameter set by the length and do
 *     not tell "s" from "f": that is set afterwards with lc_sphincs_*_set_keytype_small/fast. The signature is loaded
 *     with lc_sphincs_sig_load (chosen by the length); if it gives another parameter set, it counts as a rejection.
 * Pre-hash: there is no hash object for SHA-224, SHA-512/224 or SHA-512/256 (no interface). The library only accepts,
 * by category (internal/src/signature_domain_separation.c, signature_ph_oids): category 1, SHA-256, SHA3-256, SHAKE128
 * and those of categories 3 and 5; category 3, SHA3-384, SHA-384 and those of category 5; category 5, SHA-512, SHA3-512
 * and SHAKE256. SHA3-224 never. If the library refuses (-EOPNOTSUPP) in those cases, it counts as "policy".
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <errno.h>
#include <leancrypto/lc_sphincs.h>
#include <leancrypto/lc_rng.h>
#include <leancrypto/lc_sha256.h>
#include <leancrypto/lc_sha512.h>
#include <leancrypto/lc_sha3.h>
#include <leancrypto/lc_init.h>
#include "slhdsa_harness.h"

const char* lib_name(void)
{
    static char n[80];
    snprintf(n, sizeof(n), "%s", getenv("LC_NAME") ? getenv("LC_NAME") : "leancrypto 1.9.1");
    return n;
}

/* Test generator: returns the prepared bytes, in order. */
static uint8_t rnd_buf[256];
static size_t rnd_len = 0, rnd_pos = 0, rnd_overrun = 0;
static int fixed_generate(void* st, const uint8_t* a, size_t na, uint8_t* out, size_t n)
{
    size_t i;
    (void)st; (void)a; (void)na;
    for (i = 0; i < n; i++) {
        if (rnd_pos < rnd_len) out[i] = rnd_buf[rnd_pos++];
        else { out[i] = 0; rnd_overrun++; }
    }
    return 0;
}
static int fixed_seed(void* st, const uint8_t* s, size_t ns, const uint8_t* p, size_t np)
{
    (void)st; (void)s; (void)ns; (void)p; (void)np;
    return 0;
}
static void fixed_zero(void* st) { (void)st; }
static const struct lc_rng FIXED_RNG = {fixed_generate, fixed_seed, fixed_zero, 0};
static struct lc_rng_ctx fixed_rng_ctx = {&FIXED_RNG, NULL};
static void prepare(const uint8_t* b, size_t n) { memcpy(rnd_buf, b, n); rnd_len = n; rnd_pos = 0; rnd_overrun = 0; }

void lib_init(int argc, char** argv)
{
    (void)argc; (void)argv;
    if (lc_init(0) != 0) { printf("lc_init failed\n"); exit(2); }
}

static int key_type(const param_set_t* j, enum lc_sphincs_type* t)
{
    if (!j->shake) return 0;
    if (j->n == 16) *t = j->small ? LC_SPHINCS_SHAKE_128s : LC_SPHINCS_SHAKE_128f;
    else if (j->n == 24) *t = j->small ? LC_SPHINCS_SHAKE_192s : LC_SPHINCS_SHAKE_192f;
    else *t = j->small ? LC_SPHINCS_SHAKE_256s : LC_SPHINCS_SHAKE_256f;
    return 1;
}
int lib_supports(const param_set_t* j) { enum lc_sphincs_type t; return key_type(j, &t); }

/* ACVP name -> leancrypto hash object (NULL if there is none), and whether signature_ph_oids accepts it for n. */
static const struct lc_hash* hash_object(const char* h, int n, int* accepted)
{
    int cat = n == 16 ? 1 : n == 24 ? 3 : 5;
    *accepted = 0;
    if (strcmp(h, "SHA2-256") == 0) { *accepted = cat == 1; return lc_sha256; }
    if (strcmp(h, "SHA3-256") == 0) { *accepted = cat == 1; return lc_sha3_256; }
    if (strcmp(h, "SHAKE-128") == 0) { *accepted = cat == 1; return lc_shake128; }
    if (strcmp(h, "SHA2-384") == 0) { *accepted = cat <= 3; return lc_sha384; }
    if (strcmp(h, "SHA3-384") == 0) { *accepted = cat <= 3; return lc_sha3_384; }
    if (strcmp(h, "SHA2-512") == 0) { *accepted = 1; return lc_sha512; }
    if (strcmp(h, "SHA3-512") == 0) { *accepted = 1; return lc_sha3_512; }
    if (strcmp(h, "SHAKE-256") == 0) { *accepted = 1; return lc_shake256; }
    if (strcmp(h, "SHA3-224") == 0) return lc_sha3_224;
    return NULL;
}

static struct lc_sphincs_sk SK;
static struct lc_sphincs_pk PK;
static struct lc_sphincs_sig SIG;

int lib_keygen(const param_set_t* j, const vector_t* v, uint8_t* pk, uint8_t* sk)
{
    enum lc_sphincs_type t;
    uint8_t *p, *s;
    size_t np, ns;
    if (!key_type(j, &t)) return NO_INTERFACE;
    prepare(v->seed, v->nseed);
    if (lc_sphincs_keypair(&PK, &SK, &fixed_rng_ctx, t) != 0) return 0;
    if (rnd_pos != rnd_len || rnd_overrun) { printf("  (leancrypto: key generation asked for randomness differently)\n"); return 0; }
    if (lc_sphincs_pk_ptr(&p, &np, &PK) != 0 || lc_sphincs_sk_ptr(&s, &ns, &SK) != 0) return 0;
    if (np != j->npk || ns != j->nsk) return 0;
    memcpy(pk, p, np);
    memcpy(sk, s, ns);
    return 1;
}

/* Prepares the signing or verification context; returns NO_INTERFACE, 0 (error) or 1. */
static int sign_context(const param_set_t* j, const vector_t* v, struct lc_sphincs_ctx** c, int* accepted)
{
    const struct lc_hash* h = NULL;
    *accepted = 1;
    if (v->prehash && (h = hash_object(v->hash, j->n, accepted)) == NULL) return NO_INTERFACE;
    if (lc_sphincs_ctx_alloc(c) != 0) return 0;
    if (v->internal) lc_sphincs_ctx_internal(*c);
    else lc_sphincs_ctx_userctx(*c, v->ctx, v->nctx);
    if (h != NULL) lc_sphincs_ctx_hash(*c, h);
    return 1;
}

int lib_sign(const param_set_t* j, const vector_t* v, uint8_t* sig, size_t* nsig)
{
    enum lc_sphincs_type t;
    struct lc_sphincs_ctx* c = NULL;
    uint8_t* s;
    size_t ns;
    int r, accepted;
    if (!key_type(j, &t)) return NO_INTERFACE;
    if ((r = sign_context(j, v, &c, &accepted)) != 1) return r;
    r = lc_sphincs_sk_load(&SK, v->sk, v->nsk);
    if (r == 0) r = j->small ? lc_sphincs_sk_set_keytype_small(&SK) : lc_sphincs_sk_set_keytype_fast(&SK);
    if (r == 0 && lc_sphincs_sk_type(&SK) != t) r = -1;
    if (r == 0) {
        if (v->det == 1) r = lc_sphincs_sign_ctx(&SIG, c, v->prehash ? v->ph : v->msg, v->prehash ? v->nph : v->nmsg, &SK, NULL);
        else {
            prepare(v->addrnd, v->naddrnd);
            r = lc_sphincs_sign_ctx(&SIG, c, v->prehash ? v->ph : v->msg, v->prehash ? v->nph : v->nmsg, &SK, &fixed_rng_ctx);
            if (r == 0 && (rnd_pos != rnd_len || rnd_overrun)) { printf("  (leancrypto: signing asked for randomness differently) tcId=%s\n", v->tcid); r = -1; }
        }
    }
    lc_sphincs_ctx_zero_free(c);
    if (r == -EOPNOTSUPP && v->prehash && !accepted) return POLICY;
    if (r != 0 || lc_sphincs_sig_ptr(&s, &ns, &SIG) != 0) return 0;
    memcpy(sig, s, ns);
    *nsig = ns;
    return SIG_FIXED;
}

int lib_verify(const param_set_t* j, const vector_t* v, const uint8_t* sig, size_t nsig)
{
    enum lc_sphincs_type t;
    struct lc_sphincs_ctx* c = NULL;
    int r, accepted;
    if (!key_type(j, &t)) return NO_INTERFACE;
    if ((r = sign_context(j, v, &c, &accepted)) != 1) return r;
    r = lc_sphincs_pk_load(&PK, v->pk, v->npk);
    if (r == 0) r = j->small ? lc_sphincs_pk_set_keytype_small(&PK) : lc_sphincs_pk_set_keytype_fast(&PK);
    if (r == 0 && lc_sphincs_pk_type(&PK) != t) r = -1;
    if (r == 0) r = lc_sphincs_sig_load(&SIG, sig, nsig);
    if (r == 0 && lc_sphincs_sig_type(&SIG) != t) r = -1;
    if (r == 0) r = lc_sphincs_verify_ctx(&SIG, c, v->prehash ? v->ph : v->msg, v->prehash ? v->nph : v->nmsg, &PK);
    lc_sphincs_ctx_zero_free(c);
    if (r == -EOPNOTSUPP && v->prehash && !accepted) return POLICY;
    return r == 0;
}
