/* Adapter of the pq-crystals reference code (dilithium/ref, FIPS 204 version) for mldsa_verify_harness.h.
 *
 * Interface of ref/api.h, built three times (DILITHIUM_MODE = 2, 3, 5 = ML-DSA-44, 65, 87):
 *   pqcrystals_dilithiumN_ref_verify(sig, siglen, m, mlen, ctx, ctxlen, pk)    0 = good signature, -1 = bad
 * The signature and the context are passed with their length (the library rejects another siglen and ctxlen > 255);
 * the public key is a fixed-size array without a length: a key of another length cannot be passed and comes out as
 * "the adapter did not call the library" (R_NOT_CALLED).
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include "api.h"
#include "mldsa_verify_harness.h"

#ifndef VARIANT
#define VARIANT "?"
#endif

static char name[96];
const char* lib_name(void)
{
    snprintf(name, sizeof(name), "pq-crystals dilithium/ref %s (%s)", DILITHIUM_COMMIT, VARIANT);
    return name;
}
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

int lib_verify(int p, const uint8_t* pk, size_t npk, const uint8_t* msg, size_t nmsg, const uint8_t* ctx,
               size_t nctx, const uint8_t* sig, size_t nsig)
{
    int r;
    if (p == 44) {
        if (npk != pqcrystals_dilithium2_PUBLICKEYBYTES) return R_NOT_CALLED;
        r = pqcrystals_dilithium2_ref_verify(sig, nsig, msg, nmsg, ctx, nctx, pk);
    } else if (p == 65) {
        if (npk != pqcrystals_dilithium3_PUBLICKEYBYTES) return R_NOT_CALLED;
        r = pqcrystals_dilithium3_ref_verify(sig, nsig, msg, nmsg, ctx, nctx, pk);
    } else {
        if (npk != pqcrystals_dilithium5_PUBLICKEYBYTES) return R_NOT_CALLED;
        r = pqcrystals_dilithium5_ref_verify(sig, nsig, msg, nmsg, ctx, nctx, pk);
    }
    return r == 0 ? R_OK : R_REJECTED;
}
