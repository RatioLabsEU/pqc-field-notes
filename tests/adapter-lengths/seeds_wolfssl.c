/* wolfSSL adapter for seeds.h: wc_MlKemKey_MakeKeyWithRandom takes the length.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include "seeds.h"

const char* lib_name(void) { return "wolfSSL"; }
void lib_init(void) {}
int lib_keygen(int p, const uint8_t* seed, size_t n)
{
    MlKemKey k;
    int r;
    if (wc_MlKemKey_Init(&k, p == 512 ? WC_ML_KEM_512 : p == 768 ? WC_ML_KEM_768 : WC_ML_KEM_1024, NULL, INVALID_DEVID) != 0) return 0;
    r = wc_MlKemKey_MakeKeyWithRandom(&k, seed, (int)n);
    wc_MlKemKey_Free(&k);
    return r == 0;
}
