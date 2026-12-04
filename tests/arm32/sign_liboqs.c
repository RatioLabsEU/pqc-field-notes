/* liboqs (0.16.0) adapter for sign_harness.h. Public interface of oqs/sig.h and oqs/rand.h:
 *   OQS_SIG_new("ML-DSA-NN") and OQS_SIG_sign_with_ctx_str(sig, signature, &len, msg, mlen, ctx, ctxlen, sk): the
 *     private key is the FIPS 204 expanded key, as a fixed-length byte string (sig->length_secret_key): a key of another
 *     length cannot be passed (rejected by the adapter). Returns OQS_SUCCESS (0) on success.
 *   The public interface has no key generation from a given seed (only OQS_SIG_keypair, with randomness): the vectors
 *     of the "seed" file are "no interface". There is no external-mu signing either: the "Internal" vectors are
 *     "no interface".
 *   ML-DSA signing in liboqs 0.16.0 (mldsa-native) is the "hedged" variant: it asks OQS_randombytes for 32 bytes of
 *     rnd. OQS_randombytes_custom_algorithm (oqs/rand.h) lets the application install its own generator; the one
 *     installed here hands out the rnd to use (32 zero bytes or the vector's rnd), and the adapter checks that signing
 *     asked exactly once for 32 bytes. If not, the signature is treated as random.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <sys/random.h>
#include <oqs/oqs.h>
#include "sign_harness.h"

static const uint8_t* armed_rnd = NULL;
static int during_signing = 0, requests = 0, served = 0;
static void generator(uint8_t* b, size_t n)
{
    if (during_signing) requests++;
    if (armed_rnd != NULL && n == 32) { memcpy(b, armed_rnd, 32); served++; armed_rnd = NULL; return; }
    if (getrandom(b, n, 0) != (ssize_t)n) abort(); /* outside an armed signing: system randomness */
}

static char name[64] = "liboqs";
const char* lib_name(void) { return name; }
void lib_init(int argc, char** argv)
{
    OQS_init();
    snprintf(name, sizeof(name), "liboqs %s %s", OQS_version(), argc > 3 ? argv[3] : "");
    OQS_randombytes_custom_algorithm(generator);
}

int lib_sign(int p, const vector_t* v, output_t* s)
{
    const char* alg = p == 44 ? "ML-DSA-44" : p == 65 ? "ML-DSA-65" : "ML-DSA-87";
    static OQS_SIG* sig = NULL;
    static int p_sig = 0;
    size_t len = sizeof(s->sig);
    OQS_STATUS e;

    if (sig == NULL || p_sig != p) { OQS_SIG_free(sig); sig = OQS_SIG_new(alg); p_sig = p; }
    if (sig == NULL) { snprintf(s->reason, sizeof(s->reason), "%s not available", alg); return NO_INTERFACE; }
    if (v->seed) {
        snprintf(s->reason, sizeof(s->reason), "no key generation from a given seed");
        return NO_INTERFACE;
    }
    if (v->use_mu) {
        snprintf(s->reason, sizeof(s->reason), "no external-mu signing");
        return NO_INTERFACE;
    }
    if (v->nkey != sig->length_secret_key) {
        snprintf(s->reason, sizeof(s->reason), "the key is a fixed %zu-byte string; the interface takes no other length",
                 sig->length_secret_key);
        return ADAPTER_REJECTED;
    }
    requests = served = 0;
    armed_rnd = v->nrnd == 32 ? v->rnd : SH_ZEROS;
    during_signing = 1;
    e = OQS_SIG_sign_with_ctx_str(sig, s->sig, &len, v->nmsg ? v->msg : SH_ZEROS, v->nmsg, v->nctx ? v->ctx : NULL,
                                  v->nctx, v->key);
    during_signing = 0;
    armed_rnd = NULL;
    if (e != OQS_SUCCESS) {
        snprintf(s->reason, sizeof(s->reason), "OQS_SIG_sign_with_ctx_str returns %d", (int)e);
        return REJECTED;
    }
    s->nsig = len;
    if (!(requests == 1 && served == 1)) {
        s->randomized = 1;
        printf("  (liboqs: signing asked for randomness %d times with the generator armed; treated as random)\n", requests);
    }
    return SIGNED;
}
