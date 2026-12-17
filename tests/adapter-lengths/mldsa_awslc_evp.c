/* AWS-LC adapter for ../major-libraries/mldsa_harness.h through the EVP_PKEY interface, which takes the public key with
 * its length. (../major-libraries/mldsa_awslc.c calls ml_dsa_NN_verify, which take the key without a length, and
 * rejects itself a key of another length.)
 * With SHOW_KEYS set, it prints a line for each public key that the library refuses to load.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <openssl/evp.h>
#include <openssl/nid.h>
#include "mldsa_harness.h"

const char* lib_name(void) { return "AWS-LC (EVP_PKEY)"; }
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }
int lib_verify(int p, const uint8_t* pk, size_t npk, const uint8_t* msg, size_t nmsg, const uint8_t* ctx, size_t nctx,
               const uint8_t* sig, size_t nsig)
{
    EVP_PKEY* k = EVP_PKEY_pqdsa_new_raw_public_key(p == 44 ? NID_MLDSA44 : p == 65 ? NID_MLDSA65 : NID_MLDSA87, pk, npk);
    EVP_MD_CTX* m;
    EVP_PKEY_CTX* c = NULL;
    int ok;

    if (k == NULL) {
        if (getenv("SHOW_KEYS") != NULL) printf("  the library refuses a public key of %zu bytes\n", npk);
        return 0;
    }
    m = EVP_MD_CTX_new();
    ok = EVP_DigestVerifyInit(m, &c, NULL, NULL, k) == 1 && (nctx == 0 || EVP_PKEY_CTX_set_signature_context(c, ctx, nctx) == 1)
         && EVP_DigestVerify(m, sig, nsig, msg, nmsg) == 1;
    EVP_MD_CTX_free(m);
    EVP_PKEY_free(k);
    return ok;
}
