/* AWS-LC adapter for seeds.h: EVP_PKEY_keygen_deterministic takes the length.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <openssl/evp.h>
#include <openssl/experimental/kem_deterministic_api.h>
#include <openssl/nid.h>
#include "seeds.h"

const char* lib_name(void) { return "AWS-LC (EVP_PKEY)"; }
void lib_init(void) {}
int lib_keygen(int p, const uint8_t* seed, size_t n)
{
    EVP_PKEY_CTX* c = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL);
    EVP_PKEY* k = NULL;
    int ok = c != NULL && EVP_PKEY_CTX_kem_set_params(c, p == 512 ? NID_MLKEM512 : p == 768 ? NID_MLKEM768 : NID_MLKEM1024) == 1
             && EVP_PKEY_keygen_init(c) == 1 && EVP_PKEY_keygen_deterministic(c, &k, seed, &n) == 1;
    EVP_PKEY_free(k);
    EVP_PKEY_CTX_free(c);
    return ok;
}
