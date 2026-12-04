/* Adapter for stand-alone mldsa-native for mldsa_verify_harness.h (ML-DSA verification).
 *
 * Public interface of mldsa/mldsa_native.h, in three single-level builds (44, 65, 87) with the default prefix
 * PQCP_MLDSA_NATIVE_MLDSA<level>_ (as mlkem_native_adapter.c does with mlkem-native):
 *   verify(sig[MLDSA_BYTES], m, mlen, ctx, ctxlen, pk[MLDSA_PUBLICKEYBYTES])   0 = good signature
 * The signature and the public key are fixed-size arrays without a length: a vector with another length cannot be
 * passed and comes out as "the adapter did not call the library" (R_NOT_CALLED). ctxlen is a size_t: the library
 * itself rejects a context longer than 255 bytes (MLD_ERR_INVALID_ARG).
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <sys/random.h>
#include "mldsa_verify_harness.h"

#ifndef VARIANT
#define VARIANT "?"
#endif

#define MLD_CONFIG_PARAMETER_SET 44
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_H
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_DEFAULT_NAMESPACE_PREFIX
#undef MLD_CONFIG_NAMESPACE_PREFIX
#define MLD_CONFIG_PARAMETER_SET 65
#include "mldsa_native.h"
#undef MLD_H
#undef MLD_CONFIG_H
#undef MLD_CONFIG_PARAMETER_SET
#undef MLD_DEFAULT_NAMESPACE_PREFIX
#undef MLD_CONFIG_NAMESPACE_PREFIX
#define MLD_CONFIG_PARAMETER_SET 87
#include "mldsa_native.h"

/* Only needed by keypair() and signature(), which this adapter does not use; provided so that it links. */
int randombytes(uint8_t* out, size_t outlen);
int randombytes(uint8_t* out, size_t outlen)
{
    while (outlen > 0) {
        ssize_t r = getrandom(out, outlen, 0);
        if (r <= 0) return -1;
        out += r; outlen -= (size_t)r;
    }
    return 0;
}

static char name[96];
const char* lib_name(void)
{
    snprintf(name, sizeof(name), "mldsa-native %s (%s)", MLDN_COMMIT, VARIANT);
    return name;
}
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

int lib_verify(int p, const uint8_t* pk, size_t npk, const uint8_t* msg, size_t nmsg, const uint8_t* ctx,
               size_t nctx, const uint8_t* sig, size_t nsig)
{
    int r;
    if (p == 44) {
        if (npk != MLDSA44_PUBLICKEYBYTES || nsig != MLDSA44_BYTES) return R_NOT_CALLED;
        r = PQCP_MLDSA_NATIVE_MLDSA44_verify(sig, msg, nmsg, ctx, nctx, pk);
    } else if (p == 65) {
        if (npk != MLDSA65_PUBLICKEYBYTES || nsig != MLDSA65_BYTES) return R_NOT_CALLED;
        r = PQCP_MLDSA_NATIVE_MLDSA65_verify(sig, msg, nmsg, ctx, nctx, pk);
    } else {
        if (npk != MLDSA87_PUBLICKEYBYTES || nsig != MLDSA87_BYTES) return R_NOT_CALLED;
        r = PQCP_MLDSA_NATIVE_MLDSA87_verify(sig, msg, nmsg, ctx, nctx, pk);
    }
    return r == 0 ? R_OK : R_REJECTED;
}
