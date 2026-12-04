/* wolfSSL adapter for slhdsa_harness.h (commit pinned in run.sh, built with --enable-intelasm
 * --enable-slhdsa=yes,sha2).
 *
 * Public interface: wolfssl/wolfcrypt/wc_slhdsa.h.
 *   - Key generation: wc_SlhDsaKey_MakeKeyWithRandom(key, SK.seed, SK.prf, PK.seed), then wc_SlhDsaKey_ExportPrivate /
 *     ExportPublic.
 *   - Signing: pure SLH-DSA with wc_SlhDsaKey_SignDeterministic / SignWithRandom(addrnd); internal interface (M' given
 *     by the caller, "ACVP signatureInterface=internal", says the header) with SignMsgDeterministic /
 *     SignMsgWithRandom; HashSLH-DSA with SignHashDeterministic / SignHashWithRandom, which take PH(M) and the hash
 *     type.
 *   - Verification: wc_SlhDsaKey_Verify, VerifyMsg and VerifyHash.
 * Return convention: 0 on success; in verification, 0 = valid signature and SIG_VERIFY_E (or another negative code,
 * for example BAD_LENGTH_E if the signature does not have the right length) = not valid.
 * Interface limits: the context size is a "byte" (ctxSz), so a 256-byte context cannot be passed: those own cases
 * count as no interface.
 * Documented policy (wolfcrypt/src/wc_slhdsa.c, slhdsakey_check_hash_for_n): the pre-hash must give a strength of at
 * least n bytes; SHA-224, SHA-512/224 and SHA3-224 are never accepted; SHA-256, SHA-512/256, SHA3-256 and SHAKE128 only
 * with n = 16; SHA-384 and SHA3-384 with n <= 24. If the library refuses in those cases, it counts as "policy".
 *
 * Optional third argument: auto | no-avx512 | no-avx2 (as in ../../major-libraries/mldsa_wolfssl.c): clears the CPU
 * flags for AVX-512 (and for AVX2) before the first operation, so that wolfSSL takes the next code path. The library
 * is labelled by mode only; run.sh prints the commit.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#ifdef HAVE_CONFIG_H
    #include <config.h>
#endif
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_slhdsa.h>
#include <wolfssl/wolfcrypt/hash.h>
#include <wolfssl/wolfcrypt/cpuid.h>
#include <wolfssl/wolfcrypt/error-crypt.h>
#include "slhdsa_harness.h"

static char label[64] = "wolfSSL";
const char* lib_name(void) { return label; }

void lib_init(int argc, char** argv)
{
    const char* mode = argc > 3 ? argv[3] : "auto";
    if (strcmp(mode, "auto") != 0 && strcmp(mode, "no-avx512") != 0 && strcmp(mode, "no-avx2") != 0) {
        printf("unknown mode: %s (auto, no-avx512 or no-avx2)\n", mode);
        exit(2);
    }
    snprintf(label, sizeof(label), "wolfSSL (%s)", mode);
#if defined(WOLFSSL_X86_64_BUILD) || defined(USE_INTEL_SPEEDUP)
    (void)cpuid_get_flags();
    if (strcmp(mode, "auto") != 0) {
    #ifdef CPUID_AVX512
        cpuid_clear_flag(CPUID_AVX512);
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
    #ifdef CPUID_AVX512_VBMI
        cpuid_clear_flag(CPUID_AVX512_VBMI);
    #endif
    #ifdef CPUID_AVX512_VBMI2
        cpuid_clear_flag(CPUID_AVX512_VBMI2);
    #endif
    #ifdef CPUID_AVX512_IFMA
        cpuid_clear_flag(CPUID_AVX512_IFMA);
    #endif
    }
    if (strcmp(mode, "no-avx2") == 0) cpuid_clear_flag(CPUID_AVX2);
    if ((strcmp(mode, "auto") != 0 && (IS_INTEL_AVX512(cpuid_get_flags()) || IS_INTEL_AVX512_BW(cpuid_get_flags())))
        || (strcmp(mode, "no-avx2") == 0 && IS_INTEL_AVX2(cpuid_get_flags()))) {
        printf("could not clear the CPU flags for mode %s\n", mode);
        exit(2);
    }
#else
    if (strcmp(mode, "auto") != 0) { printf("this build has no x86_64-specific code\n"); exit(2); }
#endif
}

static int param(const param_set_t* j, enum SlhDsaParam* p)
{
    static const struct { const char* n; enum SlhDsaParam p; } t[] = {
        {"SLH-DSA-SHAKE-128s", SLHDSA_SHAKE128S}, {"SLH-DSA-SHAKE-128f", SLHDSA_SHAKE128F},
        {"SLH-DSA-SHAKE-192s", SLHDSA_SHAKE192S}, {"SLH-DSA-SHAKE-192f", SLHDSA_SHAKE192F},
        {"SLH-DSA-SHAKE-256s", SLHDSA_SHAKE256S}, {"SLH-DSA-SHAKE-256f", SLHDSA_SHAKE256F},
#ifdef WOLFSSL_SLHDSA_SHA2
        {"SLH-DSA-SHA2-128s", SLHDSA_SHA2_128S},  {"SLH-DSA-SHA2-128f", SLHDSA_SHA2_128F},
        {"SLH-DSA-SHA2-192s", SLHDSA_SHA2_192S},  {"SLH-DSA-SHA2-192f", SLHDSA_SHA2_192F},
        {"SLH-DSA-SHA2-256s", SLHDSA_SHA2_256S},  {"SLH-DSA-SHA2-256f", SLHDSA_SHA2_256F},
#endif
    };
    size_t i;
    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        if (strcmp(t[i].n, j->name) == 0) { *p = t[i].p; return 1; }
    return 0;
}

int lib_supports(const param_set_t* j)
{
    enum SlhDsaParam p;
    SlhDsaKey k;
    if (!param(j, &p)) return 0;
    if (wc_SlhDsaKey_Init(&k, p, NULL, INVALID_DEVID) != 0) return 0; /* NOT_COMPILED_IN if not in the build */
    wc_SlhDsaKey_Free(&k);
    return 1;
}

/* ACVP name -> wolfSSL hash type, and strength in bytes according to slhdsakey_check_hash_for_n (0 = never). */
static int hash_type(const char* h, enum wc_HashType* t, int* strength)
{
    static const struct { const char* n; enum wc_HashType t; int f; } tab[] = {
        {"SHA2-224", WC_HASH_TYPE_SHA224, 0},       {"SHA2-256", WC_HASH_TYPE_SHA256, 16},
        {"SHA2-384", WC_HASH_TYPE_SHA384, 24},      {"SHA2-512", WC_HASH_TYPE_SHA512, 32},
        {"SHA2-512/224", WC_HASH_TYPE_SHA512_224, 0}, {"SHA2-512/256", WC_HASH_TYPE_SHA512_256, 16},
        {"SHA3-224", WC_HASH_TYPE_SHA3_224, 0},     {"SHA3-256", WC_HASH_TYPE_SHA3_256, 16},
        {"SHA3-384", WC_HASH_TYPE_SHA3_384, 24},    {"SHA3-512", WC_HASH_TYPE_SHA3_512, 32},
        {"SHAKE-128", WC_HASH_TYPE_SHAKE128, 16},   {"SHAKE-256", WC_HASH_TYPE_SHAKE256, 32},
    };
    size_t i;
    for (i = 0; i < sizeof(tab) / sizeof(tab[0]); i++)
        if (strcmp(tab[i].n, h) == 0) { *t = tab[i].t; *strength = tab[i].f; return 1; }
    return 0;
}

int lib_keygen(const param_set_t* j, const vector_t* v, uint8_t* pk, uint8_t* sk)
{
    enum SlhDsaParam p;
    SlhDsaKey k;
    word32 npk = 256, nsk = 256;
    int ok;
    if (!param(j, &p) || wc_SlhDsaKey_Init(&k, p, NULL, INVALID_DEVID) != 0) return 0;
    ok = wc_SlhDsaKey_MakeKeyWithRandom(&k, v->seed, j->n, v->seed + j->n, j->n, v->seed + 2 * j->n, j->n) == 0
         && wc_SlhDsaKey_ExportPrivate(&k, sk, &nsk) == 0 && wc_SlhDsaKey_ExportPublic(&k, pk, &npk) == 0
         && nsk == j->nsk && npk == j->npk;
    wc_SlhDsaKey_Free(&k);
    return ok;
}

int lib_sign(const param_set_t* j, const vector_t* v, uint8_t* sig, size_t* nsig)
{
    enum SlhDsaParam p;
    enum wc_HashType ht = WC_HASH_TYPE_NONE;
    SlhDsaKey k;
    word32 n = HARNESS_MAXB;
    int r, strength = 0;
    if (!v->internal && v->nctx > 255) return NO_INTERFACE; /* ctxSz is a byte */
    if (v->prehash && !hash_type(v->hash, &ht, &strength)) return NO_INTERFACE;
    if (!param(j, &p) || wc_SlhDsaKey_Init(&k, p, NULL, INVALID_DEVID) != 0) return 0;
    r = wc_SlhDsaKey_ImportPrivate(&k, v->sk, (word32)v->nsk);
    if (r == 0) {
        if (v->internal)
            r = v->det == 1 ? wc_SlhDsaKey_SignMsgDeterministic(&k, v->msg, (word32)v->nmsg, sig, &n)
                            : wc_SlhDsaKey_SignMsgWithRandom(&k, v->msg, (word32)v->nmsg, sig, &n, v->addrnd);
        else if (v->prehash)
            r = v->det == 1 ? wc_SlhDsaKey_SignHashDeterministic(&k, v->ctx, (byte)v->nctx, v->ph, (word32)v->nph, ht, sig, &n)
                            : wc_SlhDsaKey_SignHashWithRandom(&k, v->ctx, (byte)v->nctx, v->ph, (word32)v->nph, ht, sig, &n,
                                                              v->addrnd);
        else
            r = v->det == 1 ? wc_SlhDsaKey_SignDeterministic(&k, v->ctx, (byte)v->nctx, v->msg, (word32)v->nmsg, sig, &n)
                            : wc_SlhDsaKey_SignWithRandom(&k, v->ctx, (byte)v->nctx, v->msg, (word32)v->nmsg, sig, &n,
                                                          v->addrnd);
    }
    wc_SlhDsaKey_Free(&k);
    *nsig = r == 0 ? n : 0;
    /* It refused (BAD_FUNC_ARG) a hash function that its policy does not accept for this n. */
    if (r == BAD_FUNC_ARG && v->prehash && strength < j->n) return POLICY;
    return r == 0 ? SIG_FIXED : 0;
}

int lib_verify(const param_set_t* j, const vector_t* v, const uint8_t* sig, size_t nsig)
{
    enum SlhDsaParam p;
    enum wc_HashType ht = WC_HASH_TYPE_NONE;
    SlhDsaKey k;
    int r, strength = 0;
    if (!v->internal && v->nctx > 255) return NO_INTERFACE;
    if (v->prehash && !hash_type(v->hash, &ht, &strength)) return NO_INTERFACE;
    if (!param(j, &p) || wc_SlhDsaKey_Init(&k, p, NULL, INVALID_DEVID) != 0) return 0;
    r = wc_SlhDsaKey_ImportPublic(&k, v->pk, (word32)v->npk);
    if (r == 0) {
        if (v->internal) r = wc_SlhDsaKey_VerifyMsg(&k, v->msg, (word32)v->nmsg, sig, (word32)nsig);
        else if (v->prehash)
            r = wc_SlhDsaKey_VerifyHash(&k, v->ctx, (byte)v->nctx, v->ph, (word32)v->nph, ht, sig, (word32)nsig);
        else r = wc_SlhDsaKey_Verify(&k, v->ctx, (byte)v->nctx, v->msg, (word32)v->nmsg, sig, (word32)nsig);
    }
    wc_SlhDsaKey_Free(&k);
    if (r == BAD_FUNC_ARG && v->prehash && strength < j->n) return POLICY;
    return r == 0;
}
