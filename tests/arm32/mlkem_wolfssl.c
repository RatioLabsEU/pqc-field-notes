/* wolfSSL adapter for mlkem_full_harness.h (all the Wycheproof ML-KEM files).
 *
 * Public interface of wolfssl/wolfcrypt/wc_mlkem.h; all functions return 0 on success:
 *   wc_MlKemKey_MakeKeyWithRandom(key, rand, len)          key pair from d||z (len = 64)
 *   wc_MlKemKey_EncodePublicKey / EncodePrivateKey          the ek and dk it generates
 *   wc_MlKemKey_DecodePublicKey(key, in, len)               imports ek (checks the length and the modulus)
 *   wc_MlKemKey_DecodePrivateKey(key, in, len)              imports the expanded dk
 *   wc_MlKemKey_EncapsulateWithRandom(key, c, K, m, len)    encapsulates with a fixed m
 *   wc_MlKemKey_Decapsulate(key, K, c, len)
 * All of them take the length, so this adapter always passes the vector to the library: there is no "the adapter did
 * not call" (R_NOT_CALLED) here. The lengths go in int/word32; none in Wycheproof exceeds a few thousand.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include "mlkem_full_harness.h"

#ifndef VARIANT
#define VARIANT "?"
#endif

static int type_of(int p) { return p == 512 ? WC_ML_KEM_512 : p == 768 ? WC_ML_KEM_768 : WC_ML_KEM_1024; }
static char name[96];
const char* lib_name(void)
{
    snprintf(name, sizeof(name), "wolfSSL %s (%s)", WOLFSSL_COMMIT, VARIANT);
    return name;
}
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

/* Generates the pair from the seed and leaves ek (and dk if requested) in the buffers. */
static int generate(MlKemKey* k, int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, uint8_t* dk,
                    size_t* ndk)
{
    word32 n = 0;
    if (wc_MlKemKey_Init(k, type_of(p), NULL, INVALID_DEVID) != 0) return -1;
    if (wc_MlKemKey_MakeKeyWithRandom(k, seed, (int)ns) != 0) return 0;
    if (wc_MlKemKey_PublicKeySize(k, &n) != 0 || wc_MlKemKey_EncodePublicKey(k, ek, n) != 0) return 0;
    *nek = n;
    if (dk != NULL) {
        if (wc_MlKemKey_PrivateKeySize(k, &n) != 0 || wc_MlKemKey_EncodePrivateKey(k, dk, n) != 0) return 0;
        *ndk = n;
    }
    return 1;
}

int lib_keygen(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, uint8_t* dk, size_t* ndk)
{
    MlKemKey k;
    int r = generate(&k, p, seed, ns, ek, nek, dk, ndk);
    if (r < 0) return R_REJECTED;
    wc_MlKemKey_Free(&k);
    return r ? R_OK : R_REJECTED;
}

int lib_seed(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, const uint8_t* c, size_t nc,
             uint8_t* K)
{
    MlKemKey k;
    int r = generate(&k, p, seed, ns, ek, nek, NULL, NULL);
    if (r < 0) return R_REJECTED;
    if (r) r = wc_MlKemKey_Decapsulate(&k, K, c, (word32)nc) == 0;
    wc_MlKemKey_Free(&k);
    return r ? R_OK : R_REJECTED;
}

int lib_encaps(int p, const uint8_t* ek, size_t nek, const uint8_t* m, size_t nm, uint8_t* c, size_t* nc, uint8_t* K)
{
    MlKemKey k;
    word32 n = 0;
    int ret = wc_MlKemKey_Init(&k, type_of(p), NULL, INVALID_DEVID);
    if (ret != 0) return R_REJECTED;
    ret = wc_MlKemKey_DecodePublicKey(&k, ek, (word32)nek);
    if (ret == 0) ret = wc_MlKemKey_EncapsulateWithRandom(&k, c, K, m, (int)nm);
    if (ret == 0) ret = wc_MlKemKey_CipherTextSize(&k, &n);
    wc_MlKemKey_Free(&k);
    if (ret != 0) return R_REJECTED;
    *nc = n;
    return R_OK;
}

int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K)
{
    MlKemKey k;
    int ret = wc_MlKemKey_Init(&k, type_of(p), NULL, INVALID_DEVID);
    if (ret != 0) return R_REJECTED;
    ret = wc_MlKemKey_DecodePrivateKey(&k, dk, (word32)ndk);
    if (ret == 0) ret = wc_MlKemKey_Decapsulate(&k, K, c, (word32)nc);
    wc_MlKemKey_Free(&k);
    return ret == 0 ? R_OK : R_REJECTED;
}

void lib_end(int p) { (void)p; }
