/* wolfSSL adapter for mldsa_verify_harness.h (ML-DSA verification).
 *
 * Public interface of wolfssl/wolfcrypt/wc_mldsa.h; the functions return 0 on success:
 *   wc_MlDsaKey_Init, wc_MlDsaKey_SetParams(key, WC_ML_DSA_NN), wc_MlDsaKey_ImportPubRaw(key, pk, npk),
 *   wc_MlDsaKey_VerifyCtx(key, sig, nsig, ctx, ctxLen, msg, nmsg, &res)   res = 1 if the signature is good.
 * ctxLen is one byte: a context longer than 255 bytes cannot be passed (R_NOT_CALLED). The rest (lengths of the
 * public key and of the signature) the library receives with their length.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include "mldsa_verify_harness.h"

#ifndef VARIANT
#define VARIANT "?"
#endif

static char name[96];
const char* lib_name(void)
{
    snprintf(name, sizeof(name), "wolfSSL %s (%s)", WOLFSSL_COMMIT, VARIANT);
    return name;
}
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

int lib_verify(int p, const uint8_t* pk, size_t npk, const uint8_t* msg, size_t nmsg, const uint8_t* ctx,
               size_t nctx, const uint8_t* sig, size_t nsig)
{
    wc_MlDsaKey key;
    int res = 0, ret;
    int level = p == 44 ? WC_ML_DSA_44 : p == 65 ? WC_ML_DSA_65 : WC_ML_DSA_87;

    if (nctx > 255) return R_NOT_CALLED;
    if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) return R_REJECTED;
    ret = wc_MlDsaKey_SetParams(&key, (byte)level);
    if (ret == 0) ret = wc_MlDsaKey_ImportPubRaw(&key, pk, (word32)npk);
    if (ret == 0) ret = wc_MlDsaKey_VerifyCtx(&key, sig, (word32)nsig, ctx, (byte)nctx, msg, (word32)nmsg, &res);
    wc_MlDsaKey_Free(&key);
    return ret == 0 && res == 1 ? R_OK : R_REJECTED;
}
