/* OpenSSL adapter for mlkem_full_harness.h (all the Wycheproof ML-KEM files).
 *
 * Documented EVP interface only (EVP_PKEY-ML-KEM(7), EVP_KEM-ML-KEM(7)); the functions return 1 on success:
 *   EVP_PKEY_fromdata with OSSL_PKEY_PARAM_ML_KEM_SEED (d||z)       key pair from the seed
 *   EVP_PKEY_get_octet_string_param(PUB_KEY / PRIV_KEY)             the ek and expanded dk it generates
 *   EVP_PKEY_new_raw_public_key_ex / EVP_PKEY_new_raw_private_key_ex   import ek and the expanded dk
 *   EVP_PKEY_encapsulate_init with OSSL_KEM_PARAM_IKME (m) + EVP_PKEY_encapsulate
 *   EVP_PKEY_decapsulate_init + EVP_PKEY_decapsulate
 * All of them take the length of each input, so the adapter always passes the vector to the library.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include "mlkem_full_harness.h"

#ifndef VARIANT
#define VARIANT "?"
#endif

static const char* alg(int p) { return p == 512 ? "ML-KEM-512" : p == 768 ? "ML-KEM-768" : "ML-KEM-1024"; }
static char name[96];
const char* lib_name(void)
{
    snprintf(name, sizeof(name), "OpenSSL %s (%s)", OPENSSL_COMMIT, VARIANT);
    return name;
}
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

static EVP_PKEY* from_seed(int p, const uint8_t* seed, size_t ns)
{
    EVP_PKEY_CTX* g = EVP_PKEY_CTX_new_from_name(NULL, alg(p), NULL);
    EVP_PKEY* k = NULL;
    OSSL_PARAM par[2];
    par[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, (void*)seed, ns);
    par[1] = OSSL_PARAM_construct_end();
    if (g == NULL || EVP_PKEY_fromdata_init(g) != 1 || EVP_PKEY_fromdata(g, &k, EVP_PKEY_KEYPAIR, par) != 1) k = NULL;
    EVP_PKEY_CTX_free(g);
    return k;
}

static int decaps(EVP_PKEY* k, const uint8_t* c, size_t nc, uint8_t* K)
{
    EVP_PKEY_CTX* x = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    size_t n = 32;
    int ok = x != NULL && EVP_PKEY_decapsulate_init(x, NULL) == 1 && EVP_PKEY_decapsulate(x, K, &n, c, nc) == 1 && n == 32;
    EVP_PKEY_CTX_free(x);
    return ok;
}

int lib_keygen(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, uint8_t* dk, size_t* ndk)
{
    EVP_PKEY* k = from_seed(p, seed, ns);
    int ok;
    if (k == NULL) return R_REJECTED;
    ok = EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, ek, 4096, nek) == 1 &&
         EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PRIV_KEY, dk, 4096, ndk) == 1;
    EVP_PKEY_free(k);
    return ok ? R_OK : R_REJECTED;
}

int lib_seed(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, const uint8_t* c, size_t nc,
             uint8_t* K)
{
    EVP_PKEY* k = from_seed(p, seed, ns);
    int ok;
    if (k == NULL) return R_REJECTED;
    if (EVP_PKEY_get_octet_string_param(k, OSSL_PKEY_PARAM_PUB_KEY, ek, 4096, nek) != 1) *nek = 0;
    ok = decaps(k, c, nc, K);
    EVP_PKEY_free(k);
    return ok ? R_OK : R_REJECTED;
}

int lib_encaps(int p, const uint8_t* ek, size_t nek, const uint8_t* m, size_t nm, uint8_t* c, size_t* nc, uint8_t* K)
{
    EVP_PKEY* k = EVP_PKEY_new_raw_public_key_ex(NULL, alg(p), NULL, ek, nek);
    EVP_PKEY_CTX* x;
    OSSL_PARAM par[2];
    size_t n = 32, ncl = 4096;
    int ok;
    if (k == NULL) return R_REJECTED;
    x = EVP_PKEY_CTX_new_from_pkey(NULL, k, NULL);
    par[0] = OSSL_PARAM_construct_octet_string(OSSL_KEM_PARAM_IKME, (void*)m, nm);
    par[1] = OSSL_PARAM_construct_end();
    ok = x != NULL && EVP_PKEY_encapsulate_init(x, par) == 1 && EVP_PKEY_encapsulate(x, c, &ncl, K, &n) == 1 && n == 32;
    EVP_PKEY_CTX_free(x);
    EVP_PKEY_free(k);
    if (!ok) return R_REJECTED;
    *nc = ncl;
    return R_OK;
}

int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K)
{
    EVP_PKEY* k = EVP_PKEY_new_raw_private_key_ex(NULL, alg(p), NULL, dk, ndk);
    int ok;
    if (k == NULL) return R_REJECTED;
    ok = decaps(k, c, nc, K);
    EVP_PKEY_free(k);
    return ok ? R_OK : R_REJECTED;
}

void lib_end(int p) { (void)p; }
