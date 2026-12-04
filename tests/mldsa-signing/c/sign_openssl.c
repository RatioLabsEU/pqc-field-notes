/* OpenSSL adapter for sign_harness.h. Documented public interface only:
 *   EVP_PKEY-ML-DSA(7):      key from the seed (OSSL_PKEY_PARAM_ML_DSA_SEED) or from the expanded private key
 *                            (OSSL_PKEY_PARAM_PRIV_KEY) with EVP_PKEY_fromdata; the public key is not passed, so that
 *                            the library derives it and the harness compares it.
 *   EVP_SIGNATURE-ML-DSA(7): EVP_PKEY_sign_message_init + EVP_PKEY_sign with the parameters "context-string",
 *                            "deterministic" (rnd = 32 zero bytes), "test-entropy" (the vector's rnd) and "mu"
 *                            (external mu).
 * Return convention: EVP_PKEY_fromdata, EVP_PKEY_sign_message_init and EVP_PKEY_sign return 1 on success
 * (EVP_PKEY_fromdata(3), EVP_PKEY_sign(3)); any other value is a rejection and the error on the stack is kept.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include "sign_harness.h"

const char* lib_name(void) { return "OpenSSL"; }
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

static int error(output_t* s, const char* where)
{
    unsigned long e = ERR_get_error();
    char b[256] = "";
    if (e) ERR_error_string_n(e, b, sizeof(b));
    else snprintf(b, sizeof(b), "(returns an error without leaving anything on the error stack)");
    snprintf(s->reason, sizeof(s->reason), "%s: %s", where, b);
    ERR_clear_error();
    return REJECTED;
}

int lib_sign(int p, const vector_t* v, output_t* s)
{
    const char* alg = p == 44 ? "ML-DSA-44" : p == 65 ? "ML-DSA-65" : "ML-DSA-87";
    EVP_PKEY_CTX* kctx = EVP_PKEY_CTX_new_from_name(NULL, alg, NULL);
    EVP_PKEY_CTX* sctx = NULL;
    EVP_SIGNATURE* salg = NULL;
    EVP_PKEY* key = NULL;
    OSSL_PARAM kp[2], sp[5];
    int det = 1, use_mu = v->use_mu, n = 0, r = REJECTED;
    size_t len = sizeof(s->sig);
    const uint8_t* m = v->use_mu ? v->mu : v->msg;
    size_t mlen = v->use_mu ? v->nmu : v->nmsg;

    /* 1. Key: seed or expanded private key, as an OCTET STRING */
    kp[0] = OSSL_PARAM_construct_octet_string(v->seed ? OSSL_PKEY_PARAM_ML_DSA_SEED : OSSL_PKEY_PARAM_PRIV_KEY,
                                              (void*)v->key, v->nkey);
    kp[1] = OSSL_PARAM_construct_end();
    if (kctx == NULL || EVP_PKEY_fromdata_init(kctx) != 1) { r = error(s, "fromdata_init"); goto done; }
    if (EVP_PKEY_fromdata(kctx, &key, EVP_PKEY_KEYPAIR, kp) != 1) { r = error(s, "EVP_PKEY_fromdata"); goto done; }
    s->npk = sizeof(s->pk);
    if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, s->pk, sizeof(s->pk), &s->npk) != 1) s->npk = 0;

    /* 2. Signature parameters */
    if (use_mu) sp[n++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &use_mu);
    else if (v->has_ctx)
        sp[n++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void*)v->ctx, v->nctx);
    if (v->nrnd > 0)
        sp[n++] = OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_TEST_ENTROPY, (void*)v->rnd, v->nrnd);
    else
        sp[n++] = OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &det);
    sp[n] = OSSL_PARAM_construct_end();

    /* 3. Signature */
    sctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    salg = EVP_SIGNATURE_fetch(NULL, alg, NULL);
    if (sctx == NULL || salg == NULL) { r = error(s, "signing context"); goto done; }
    if (EVP_PKEY_sign_message_init(sctx, salg, sp) != 1) { r = error(s, "EVP_PKEY_sign_message_init"); goto done; }
    if (EVP_PKEY_sign(sctx, s->sig, &len, m, mlen) != 1) { r = error(s, "EVP_PKEY_sign"); goto done; }
    s->nsig = len;
    r = SIGNED;
done:
    EVP_SIGNATURE_free(salg);
    EVP_PKEY_CTX_free(sctx);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(kctx);
    return r;
}
