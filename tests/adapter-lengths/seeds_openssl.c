/* OpenSSL adapter for seeds.h: EVP_PKEY_fromdata with the parameter "seed", an octet string with its length.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include "seeds.h"

const char* lib_name(void) { return "OpenSSL"; }
void lib_init(void) {}
int lib_keygen(int p, const uint8_t* seed, size_t n)
{
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new_from_name(NULL, p == 512 ? "ML-KEM-512" : p == 768 ? "ML-KEM-768" : "ML-KEM-1024", NULL);
    EVP_PKEY* k = NULL;
    OSSL_PARAM par[2];
    int ok;
    par[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, (void*)seed, n);
    par[1] = OSSL_PARAM_construct_end();
    ok = c != NULL && EVP_PKEY_fromdata_init(c) > 0 && EVP_PKEY_fromdata(c, &k, EVP_PKEY_KEYPAIR, par) > 0;
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    return ok;
}
