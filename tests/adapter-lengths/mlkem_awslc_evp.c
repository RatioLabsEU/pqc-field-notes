/* AWS-LC adapter for ../major-libraries/mlkem_harness.h through the EVP_PKEY interface, which takes keys and
 * ciphertexts with their length. (../major-libraries/mlkem_awslc.c calls ml_kem_NNN_*, which take them without a length,
 * and rejects itself those of another length.) The harness still rejects the seeds of the wrong length: see seeds.h.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <openssl/evp.h>
#include <openssl/experimental/kem_deterministic_api.h>
#include <openssl/nid.h>
#include "mlkem_harness.h"

static int nid(int p) { return p == 512 ? NID_MLKEM512 : p == 768 ? NID_MLKEM768 : NID_MLKEM1024; }
const char* lib_name(void) { return "AWS-LC (EVP_PKEY)"; }
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

static int decaps(EVP_PKEY* k, const uint8_t* c, size_t nc, uint8_t* K)
{
    EVP_PKEY_CTX* x = EVP_PKEY_CTX_new(k, NULL);
    size_t n = 32;
    int ok = EVP_PKEY_decapsulate(x, K, &n, c, nc) == 1;
    EVP_PKEY_CTX_free(x);
    return ok;
}
int lib_seed(int p, const uint8_t* seed, uint8_t* ek, size_t* nek, const uint8_t* c, size_t nc, uint8_t* K)
{
    EVP_PKEY_CTX* x = EVP_PKEY_CTX_new_id(EVP_PKEY_KEM, NULL);
    EVP_PKEY* k = NULL;
    size_t n = 64;
    int ok = EVP_PKEY_CTX_kem_set_params(x, nid(p)) == 1 && EVP_PKEY_keygen_init(x) == 1 && EVP_PKEY_keygen_deterministic(x, &k, seed, &n) == 1;
    EVP_PKEY_CTX_free(x);
    if (!ok) return 0;
    *nek = MK_EK(p);
    if (EVP_PKEY_get_raw_public_key(k, ek, nek) != 1) *nek = 0;
    ok = decaps(k, c, nc, K);
    EVP_PKEY_free(k);
    return ok;
}
int lib_encaps(int p, const uint8_t* ek, size_t nek, const uint8_t* m, uint8_t* c, size_t* nc, uint8_t* K)
{
    EVP_PKEY* k = EVP_PKEY_kem_new_raw_public_key(nid(p), ek, nek);
    EVP_PKEY_CTX* x;
    size_t nK = 32, nm = 32;
    int ok;
    if (k == NULL) return 0;
    x = EVP_PKEY_CTX_new(k, NULL);
    *nc = MK_CT(p);
    ok = EVP_PKEY_encapsulate_deterministic(x, c, nc, K, &nK, m, &nm) == 1;
    EVP_PKEY_CTX_free(x);
    EVP_PKEY_free(k);
    return ok;
}
int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K)
{
    EVP_PKEY* k = EVP_PKEY_kem_new_raw_secret_key(nid(p), dk, ndk);
    int ok;
    if (k == NULL) return 0;
    ok = decaps(k, c, nc, K);
    EVP_PKEY_free(k);
    return ok;
}
