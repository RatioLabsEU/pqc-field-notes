/* wolfSSL adapter for sign_harness.h (wc_MlDsaKey interface of wolfssl/wolfcrypt/wc_mldsa.h).
 *
 *   wc_MlDsaKey_MakeKeyFromSeed(key, seed): the seed is passed without a length (always 32 bytes), so a seed of
 *     another length cannot be given to it: the adapter counts those vectors as "rejected by the adapter".
 *   wc_MlDsaKey_ImportPrivRaw(key, priv, privSz): imports the FIPS 204 expanded private key.
 *   wc_MlDsaKey_SignCtxWithSeed(key, ctx, ctxLen, sig, &sigLen, msg, msgLen, seed): signs with a context and with the
 *     rnd it is given ("seed", 32 bytes): 32 zero bytes for the deterministic variant, the vector's rnd if it has one.
 *     ctxLen is one byte: a 256-byte context cannot be passed (rejected by the adapter).
 *   wc_MlDsaKey_SignMuWithSeed(key, sig, &sigLen, mu, muLen, seed): signs an external mu.
 *   wc_MlDsaKey_ExportPubRaw: the public key derived from the seed, which the harness compares.
 * All of them return 0 on success (wc_mldsa.h and wolfcrypt/src/wc_mldsa.c).
 *
 * Optional third argument: auto | no-avx512 | no-avx2, as in ../major-libraries/mldsa_wolfssl.c: wolfSSL's CPU flags
 * are cleared before the first operation so that it takes the next code path.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <wolfssl/wolfcrypt/cpuid.h>
#include "sign_harness.h"

static char name[64] = "wolfSSL";
const char* lib_name(void) { return name; }

void lib_init(int argc, char** argv)
{
    const char* mode = argc > 3 ? argv[3] : "auto";
    if (strcmp(mode, "auto") != 0 && strcmp(mode, "no-avx512") != 0 && strcmp(mode, "no-avx2") != 0) {
        printf("unknown mode: %s (auto, no-avx512 or no-avx2)\n", mode);
        exit(2);
    }
    snprintf(name, sizeof(name), "wolfSSL (%s)", mode);
#if defined(WOLFSSL_X86_64_BUILD) || defined(USE_INTEL_SPEEDUP)
    (void)cpuid_get_flags();
    if (strcmp(mode, "no-avx512") == 0 || strcmp(mode, "no-avx2") == 0) {
    #ifdef CPUID_AVX512
        cpuid_clear_flag(CPUID_AVX512);
    #endif
    #ifdef CPUID_AVX512_VBMI
        cpuid_clear_flag(CPUID_AVX512_VBMI);
    #endif
    #ifdef CPUID_AVX512_VBMI2
        cpuid_clear_flag(CPUID_AVX512_VBMI2);
    #endif
    #ifdef CPUID_AVX512_BW
        cpuid_clear_flag(CPUID_AVX512_BW);
    #endif
    #ifdef CPUID_AVX512_VL
        cpuid_clear_flag(CPUID_AVX512_VL);
    #endif
    #ifdef CPUID_AVX512_DQ
        cpuid_clear_flag(CPUID_AVX512_DQ);
    #endif
    #ifdef CPUID_AVX512_IFMA
        cpuid_clear_flag(CPUID_AVX512_IFMA);
    #endif
    }
    if (strcmp(mode, "no-avx2") == 0)
        cpuid_clear_flag(CPUID_AVX2);
    if ((strcmp(mode, "auto") != 0 && IS_INTEL_AVX512(cpuid_get_flags())) ||
        (strcmp(mode, "no-avx2") == 0 && IS_INTEL_AVX2(cpuid_get_flags()))) {
        printf("could not clear the CPU flags for mode %s\n", mode);
        exit(2);
    }
#else
    if (strcmp(mode, "auto") != 0) {
        printf("this wolfSSL build does not choose its code at run time: mode %s not available\n", mode);
        exit(2);
    }
#endif
}

int lib_sign(int p, const vector_t* v, output_t* s)
{
    wc_MlDsaKey key;
    int level = p == 44 ? WC_ML_DSA_44 : p == 65 ? WC_ML_DSA_65 : WC_ML_DSA_87;
    int ret, r = REJECTED;
    word32 len = (word32)sizeof(s->sig), lpk = (word32)sizeof(s->pk);
    const uint8_t* rnd = v->nrnd > 0 ? v->rnd : SH_ZEROS;

    if (v->seed && v->nkey != 32) {
        snprintf(s->reason, sizeof(s->reason), "wc_MlDsaKey_MakeKeyFromSeed takes no seed length");
        return ADAPTER_REJECTED;
    }
    if (!v->use_mu && v->nctx > 255) {
        snprintf(s->reason, sizeof(s->reason), "the context length is passed in one byte (ctxLen)");
        return ADAPTER_REJECTED;
    }
    if (v->nrnd != 0 && v->nrnd != 32) {
        snprintf(s->reason, sizeof(s->reason), "rnd of %zu bytes", v->nrnd);
        return NO_INTERFACE;
    }
    if (wc_MlDsaKey_Init(&key, NULL, INVALID_DEVID) != 0) {
        snprintf(s->reason, sizeof(s->reason), "wc_MlDsaKey_Init");
        return REJECTED;
    }
    ret = wc_MlDsaKey_SetParams(&key, (byte)level);
    if (ret != 0) { snprintf(s->reason, sizeof(s->reason), "SetParams %d", ret); goto done; }
    if (v->seed) {
        ret = wc_MlDsaKey_MakeKeyFromSeed(&key, v->key);
        if (ret != 0) { snprintf(s->reason, sizeof(s->reason), "wc_MlDsaKey_MakeKeyFromSeed %d", ret); goto done; }
        if (wc_MlDsaKey_ExportPubRaw(&key, s->pk, &lpk) == 0) s->npk = lpk;
    } else {
        ret = wc_MlDsaKey_ImportPrivRaw(&key, v->nkey ? v->key : SH_ZEROS, (word32)v->nkey);
        if (ret != 0) { snprintf(s->reason, sizeof(s->reason), "wc_MlDsaKey_ImportPrivRaw %d", ret); goto done; }
    }
    if (v->use_mu)
        ret = wc_MlDsaKey_SignMuWithSeed(&key, s->sig, &len, v->mu, (word32)v->nmu, rnd);
    else
        ret = wc_MlDsaKey_SignCtxWithSeed(&key, v->nctx ? v->ctx : SH_ZEROS, (byte)v->nctx, s->sig, &len,
                                          v->nmsg ? v->msg : SH_ZEROS, (word32)v->nmsg, rnd);
    if (ret != 0) {
        snprintf(s->reason, sizeof(s->reason), "%s %d", v->use_mu ? "wc_MlDsaKey_SignMuWithSeed" : "wc_MlDsaKey_SignCtxWithSeed", ret);
        goto done;
    }
    s->nsig = len;
    r = SIGNED;
done:
    wc_MlDsaKey_Free(&key);
    return r;
}
