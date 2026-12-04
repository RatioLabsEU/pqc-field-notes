/* liboqs 0.16.0 adapter for slhdsa_harness.h.
 *
 * What 0.16.0 has: FIPS 205 SLH-DSA (not the pre-standard SPHINCS+, which is no longer in src/sig/), in 156 variants:
 * "SLH_DSA_PURE_<set>" (pure SLH-DSA, 12 parameter sets) and "SLH_DSA_<hash>_PREHASH_<set>" (HashSLH-DSA with 12 hash
 * functions per set). The code is slh_dsa_c (src/sig/slh_dsa/slh_dsa_c), portable C only.
 * Public interface: oqs/sig.h (OQS_SIG_new, OQS_SIG_keypair, OQS_SIG_sign_with_ctx_str, OQS_SIG_verify_with_ctx_str) and
 * oqs/rand.h (OQS_randombytes_custom_algorithm).
 *   - There is no key generation from a seed, no deterministic signing and no way to pass addrnd: the functions take
 *     their randomness from OQS_randombytes. With OQS_randombytes_custom_algorithm (public interface) the adapter
 *     installs a generator that returns exactly the bytes of the vector: SK.seed || SK.prf || PK.seed for key
 *     generation (slh_keygen asks for 3n bytes at once, slh_dsa.c, algorithm 21) and addrnd for signing. For the
 *     deterministic vectors it returns PK.seed, which is what FIPS 205 (algorithm 19, line 2, and section 9.2) defines
 *     as deterministic signing: this is an emulation, the library has no deterministic mode. If the library asks for
 *     another number of bytes, the vector is marked as an error.
 *   - HashSLH-DSA: the PREHASH variant takes the whole message and computes PH(M) itself.
 *   - Internal interface: not public; no interface.
 *   - The public key is passed without a length: a key of another length is no interface.
 * Return convention: OQS_SUCCESS (0) on success; in verification, OQS_SUCCESS = valid, OQS_ERROR = not valid.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <oqs/oqs.h>
#include "slhdsa_harness.h"

const char* lib_name(void) { return "liboqs " OQS_VERSION_TEXT; }

/* Test generator: returns the prepared bytes and counts the requests. */
static uint8_t rnd_buf[256];
static size_t rnd_len = 0, requests = 0, bad_request = 0;
static void fixed_rng(uint8_t* out, size_t n)
{
    requests++;
    if (n != rnd_len) { bad_request++; memset(out, 0, n); return; }
    memcpy(out, rnd_buf, n);
    rnd_len = 0; /* a single delivery per operation */
}
static void prepare(const uint8_t* b, size_t n) { memcpy(rnd_buf, b, n); rnd_len = n; requests = 0; bad_request = 0; }

void lib_init(int argc, char** argv)
{
    (void)argc; (void)argv;
    OQS_init();
    OQS_randombytes_custom_algorithm(fixed_rng);
}

/* "SLH-DSA-SHA2-128s" -> "SHA2_128S"; "SHA2-512/224" -> "SHA2_512_224". */
static void upper(char* d, const char* s)
{
    for (; *s; s++) *d++ = (*s == '-' || *s == '/') ? '_' : (*s >= 'a' && *s <= 'z') ? (char)(*s - 32) : *s;
    *d = 0;
}
static OQS_SIG* algorithm(const param_set_t* j, const vector_t* v)
{
    static OQS_SIG* cache[16];
    static char names[16][96];
    static int ncache = 0;
    char pset[48], h[32], n[96];
    int i;
    upper(pset, j->name + 8); /* after "SLH-DSA-" */
    if (v != NULL && v->prehash) { upper(h, v->hash); snprintf(n, sizeof(n), "SLH_DSA_%s_PREHASH_%s", h, pset); }
    else snprintf(n, sizeof(n), "SLH_DSA_PURE_%s", pset);
    for (i = 0; i < ncache; i++)
        if (strcmp(names[i], n) == 0) return cache[i];
    if (ncache == 16) { for (i = 0; i < ncache; i++) OQS_SIG_free(cache[i]); ncache = 0; }
    if (!OQS_SIG_alg_is_enabled(n)) return NULL;
    snprintf(names[ncache], sizeof(names[0]), "%s", n);
    cache[ncache] = OQS_SIG_new(n);
    return cache[ncache++];
}

int lib_supports(const param_set_t* j) { return algorithm(j, NULL) != NULL; }

int lib_keygen(const param_set_t* j, const vector_t* v, uint8_t* pk, uint8_t* sk)
{
    OQS_SIG* s = algorithm(j, NULL);
    OQS_STATUS r;
    if (s == NULL) return NO_INTERFACE;
    prepare(v->seed, v->nseed);
    r = OQS_SIG_keypair(s, pk, sk);
    if (bad_request || requests != 1) { printf("  (liboqs: key generation asked for randomness differently: %zu requests)\n", requests); return 0; }
    return r == OQS_SUCCESS;
}

int lib_sign(const param_set_t* j, const vector_t* v, uint8_t* sig, size_t* nsig)
{
    OQS_SIG* s;
    OQS_STATUS r;
    if (v->internal) return NO_INTERFACE;
    if ((s = algorithm(j, v)) == NULL) return NO_INTERFACE;
    if (v->nsk != j->nsk) return NO_INTERFACE;
    /* deterministic: opt_rand = PK.seed, which is in sk[2n..3n) */
    if (v->det == 1) prepare(v->sk + 2 * j->n, j->n);
    else prepare(v->addrnd, v->naddrnd);
    *nsig = HARNESS_MAXB;
    r = OQS_SIG_sign_with_ctx_str(s, sig, nsig, v->msg, v->nmsg, v->ctx, v->nctx, v->sk);
    if (r == OQS_SUCCESS && (bad_request || requests != 1)) {
        printf("  (liboqs: signing asked for randomness differently: %zu requests)\n", requests);
        return 0;
    }
    return r == OQS_SUCCESS ? SIG_FIXED : 0;
}

int lib_verify(const param_set_t* j, const vector_t* v, const uint8_t* sig, size_t nsig)
{
    OQS_SIG* s;
    if (v->internal) return NO_INTERFACE;
    if ((s = algorithm(j, v)) == NULL) return NO_INTERFACE;
    if (v->npk != j->npk) return NO_INTERFACE;
    return OQS_SIG_verify_with_ctx_str(s, v->msg, v->nmsg, sig, nsig, v->ctx, v->nctx, v->pk) == OQS_SUCCESS;
}
