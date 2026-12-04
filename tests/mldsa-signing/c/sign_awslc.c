/* AWS-LC adapter for sign_harness.h. Public interface only (include/openssl/evp.h):
 *   EVP_PKEY_pqdsa_new_raw_private_key(nid, in, len): the documentation says it takes the expanded private key or the
 *     32-byte seed ("If the contents of |in| is the private key seed, then this function will generate the
 *     corresponding key pair"); returns NULL on error.
 *   EVP_DigestSignInit + EVP_PKEY_CTX_set1_signature_context_string + EVP_DigestSign: signs the message with a context
 *     (they return 1 on success).
 *   EVP_PKEY_sign_init + EVP_PKEY_sign: external-mu signing ("the pre-hashed |mu| input", evp.h).
 * AWS-LC's public interface offers no deterministic signing and no way to set rnd: it always signs with its own
 * randomness (the FIPS 204 "hedged" variant). The signatures are therefore not compared byte for byte
 * (s->randomized = 1) and are verified separately with cross_verify.c; the "Randomized" vector (fixed rnd) cannot be
 * tested and counts as no interface.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/nid.h>
#include "sign_harness.h"

const char* lib_name(void) { return "AWS-LC"; }
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

static int error(output_t* s, const char* where)
{
    uint32_t e = ERR_get_error();
    char b[256] = "";
    if (e) ERR_error_string_n(e, b, sizeof(b));
    else snprintf(b, sizeof(b), "(returns an error without leaving anything on the error stack)");
    snprintf(s->reason, sizeof(s->reason), "%s: %s", where, b);
    ERR_clear_error();
    return REJECTED;
}

int lib_sign(int p, const vector_t* v, output_t* s)
{
    int nid = p == 44 ? NID_MLDSA44 : p == 65 ? NID_MLDSA65 : NID_MLDSA87;
    EVP_PKEY* key;
    EVP_MD_CTX* m = NULL;
    EVP_PKEY_CTX* pctx = NULL;
    size_t len = sizeof(s->sig);
    int r = REJECTED;

    if (v->nrnd > 0) {
        snprintf(s->reason, sizeof(s->reason), "no public way to set rnd (signs with its own randomness)");
        return NO_INTERFACE;
    }
    /* Key: the same function takes the seed (32 bytes) or the expanded key; any other length is an error of the
     * library. A non-null pointer is passed even when the length is 0. */
    key = EVP_PKEY_pqdsa_new_raw_private_key(nid, v->nkey ? v->key : SH_ZEROS, v->nkey);
    if (key == NULL) return error(s, "EVP_PKEY_pqdsa_new_raw_private_key");
    s->npk = sizeof(s->pk);
    if (EVP_PKEY_get_raw_public_key(key, s->pk, &s->npk) != 1) { s->npk = 0; ERR_clear_error(); }

    if (v->use_mu) {
        pctx = EVP_PKEY_CTX_new(key, NULL);
        if (pctx == NULL || EVP_PKEY_sign_init(pctx) != 1) { r = error(s, "EVP_PKEY_sign_init"); goto done; }
        if (EVP_PKEY_sign(pctx, s->sig, &len, v->mu, v->nmu) != 1) { r = error(s, "EVP_PKEY_sign (mu)"); goto done; }
    } else {
        EVP_PKEY_CTX* dctx = NULL; /* owned by m: not freed separately */
        m = EVP_MD_CTX_new();
        if (m == NULL || EVP_DigestSignInit(m, &dctx, NULL, NULL, key) != 1) { r = error(s, "EVP_DigestSignInit"); goto done; }
        if (v->has_ctx && EVP_PKEY_CTX_set1_signature_context_string(dctx, v->ctx, v->nctx) != 1) {
            r = error(s, "EVP_PKEY_CTX_set1_signature_context_string");
            goto done;
        }
        if (EVP_DigestSign(m, s->sig, &len, v->msg, v->nmsg) != 1) { r = error(s, "EVP_DigestSign"); goto done; }
    }
    s->nsig = len;
    s->randomized = 1;
    r = SIGNED;
done:
    EVP_MD_CTX_free(m);
    EVP_PKEY_CTX_free(pctx);
    EVP_PKEY_free(key);
    return r;
}
