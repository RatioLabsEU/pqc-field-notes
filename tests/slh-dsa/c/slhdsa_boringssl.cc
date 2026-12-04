/* BoringSSL adapter for slhdsa_harness.h (commit pinned in run.sh).
 *
 * Public interface: include/openssl/slhdsa.h. Only two parameter sets: SLH-DSA-SHA2-128s and SLH-DSA-SHAKE-256f.
 *   - Key generation: SLHDSA_*_generate_key_from_seed(pk, sk, seed) with seed = SK.seed || SK.prf || PK.seed (3n).
 *   - Signing: SLHDSA_*_sign(sig, sk, msg, ctx) "slowly generates a ... signature"; always with its own randomness
 *     (there is no deterministic mode and no way to pass addrnd), so the signature cannot be compared: the harness
 *     checks that it verifies under the public key of the vector. Returns 1 on success and 0 if the context is longer
 *     than 255 bytes.
 *   - Verification: SLHDSA_*_verify(sig, nsig, pk, msg, ctx): 1 if valid, 0 if not.
 *   - Pre-hash: only for SHA2-128s, SLHDSA_SHA2_128S_prehash_sign/verify with NID_sha256 and
 *     SLHDSA_SHA2_128S_prehash_warning_nonstandard_sign/verify with NID_sha384 (they take PH(M)); the other pre-hash
 *     functions do not exist in this interface.
 *   - Internal interface: not public (crypto/slhdsa/internal.h); no interface.
 *   - The public key is passed as a fixed-size array: a key of another length can only be tried through the EVP
 *     interface (EVP_PKEY_from_raw_public_key with EVP_pkey_slh_dsa_*), which is the one used in that case.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <openssl/slhdsa.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include <openssl/err.h>
#include "slhdsa_harness.h"

const char* lib_name(void) { return "BoringSSL"; }
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

static int is_128s(const param_set_t* j) { return strcmp(j->name, "SLH-DSA-SHA2-128s") == 0; }
static int is_256f(const param_set_t* j) { return strcmp(j->name, "SLH-DSA-SHAKE-256f") == 0; }
int lib_supports(const param_set_t* j) { return is_128s(j) || is_256f(j); }

int lib_keygen(const param_set_t* j, const vector_t* v, uint8_t* pk, uint8_t* sk)
{
    if (v->nseed != (size_t)(3 * j->n)) return 0;
    if (is_128s(j)) SLHDSA_SHA2_128S_generate_key_from_seed(pk, sk, v->seed);
    else SLHDSA_SHAKE_256F_generate_key_from_seed(pk, sk, v->seed);
    return 1;
}

int lib_sign(const param_set_t* j, const vector_t* v, uint8_t* sig, size_t* nsig)
{
    int r;
    if (v->internal) return NO_INTERFACE;
    if (v->nsk != j->nsk) return NO_INTERFACE; /* fixed-size array */
    *nsig = j->nsig;
    if (v->prehash) {
        if (!is_128s(j)) return NO_INTERFACE;
        if (strcmp(v->hash, "SHA2-256") == 0)
            r = SLHDSA_SHA2_128S_prehash_sign(sig, v->sk, v->ph, v->nph, NID_sha256, v->ctx, v->nctx);
        else if (strcmp(v->hash, "SHA2-384") == 0)
            r = SLHDSA_SHA2_128S_prehash_warning_nonstandard_sign(sig, v->sk, v->ph, v->nph, NID_sha384, v->ctx, v->nctx);
        else return NO_INTERFACE;
    } else if (is_128s(j)) r = SLHDSA_SHA2_128S_sign(sig, v->sk, v->msg, v->nmsg, v->ctx, v->nctx);
    else r = SLHDSA_SHAKE_256F_sign(sig, v->sk, v->msg, v->nmsg, v->ctx, v->nctx);
    ERR_clear_error();
    return r == 1 ? SIG_RANDOM : 0;
}

/* Public key whose length is not 2n: only through EVP, and only for pure SLH-DSA with an empty context (EVP has no way
 * to pass the context). */
static int verify_evp(const param_set_t* j, const vector_t* v, const uint8_t* sig, size_t nsig)
{
    const EVP_PKEY_ALG* alg = is_128s(j) ? EVP_pkey_slh_dsa_sha2_128s() : EVP_pkey_slh_dsa_shake_256f();
    EVP_PKEY* p;
    EVP_MD_CTX* c;
    int r = 0;
    if (v->internal || v->prehash || v->nctx != 0) return NO_INTERFACE;
    p = EVP_PKEY_from_raw_public_key(alg, v->pk, v->npk);
    if (p == NULL) { ERR_clear_error(); return 0; } /* key rejected on import */
    c = EVP_MD_CTX_new();
    if (c != NULL && EVP_DigestVerifyInit(c, NULL, NULL, NULL, p) == 1)
        r = EVP_DigestVerify(c, sig, nsig, v->msg, v->nmsg) == 1;
    EVP_MD_CTX_free(c);
    EVP_PKEY_free(p);
    ERR_clear_error();
    return r;
}

int lib_verify(const param_set_t* j, const vector_t* v, const uint8_t* sig, size_t nsig)
{
    int r;
    if (v->internal) return NO_INTERFACE;
    if (v->npk != j->npk) return verify_evp(j, v, sig, nsig);
    if (v->prehash) {
        if (!is_128s(j)) return NO_INTERFACE;
        if (strcmp(v->hash, "SHA2-256") == 0)
            r = SLHDSA_SHA2_128S_prehash_verify(sig, nsig, v->pk, v->ph, v->nph, NID_sha256, v->ctx, v->nctx);
        else if (strcmp(v->hash, "SHA2-384") == 0)
            r = SLHDSA_SHA2_128S_prehash_warning_nonstandard_verify(sig, nsig, v->pk, v->ph, v->nph, NID_sha384,
                                                                    v->ctx, v->nctx);
        else return NO_INTERFACE;
    } else if (is_128s(j)) r = SLHDSA_SHA2_128S_verify(sig, nsig, v->pk, v->msg, v->nmsg, v->ctx, v->nctx);
    else r = SLHDSA_SHAKE_256F_verify(sig, nsig, v->pk, v->msg, v->nmsg, v->ctx, v->nctx);
    ERR_clear_error();
    /* Check of the EVP path (the one used for keys of the wrong length): on our own vectors with a key of the right
     * length and an empty context it has to give the same answer as the direct function. */
    if (v->own && !v->prehash && v->nctx == 0) {
        int e = verify_evp(j, v, sig, nsig);
        if (e != (r == 1)) printf("  WARNING: EVP (%d) and SLHDSA_*_verify (%d) disagree for tcId=%s\n", e, r, v->tcid);
        else printf("  EVP check: agrees with SLHDSA_*_verify for tcId=%s (%s)\n", v->tcid, e ? "accepts" : "rejects");
    }
    return r == 1;
}
