/* liboqs adapter for mldsa_verify_harness.h (ML-DSA verification).
 *
 * Public interface of oqs/sig.h:
 *   OQS_SIG_verify_with_ctx_str(sig, m, mlen, signature, nsignature, ctx, nctx, pk)   OQS_SUCCESS (0) = good signature
 * The signature and the context are passed with their length; the public key is a fixed-length byte string
 * (sig->length_public_key) without a length parameter: a key of another length cannot be passed (R_NOT_CALLED).
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <oqs/oqs.h>
#include "mldsa_verify_harness.h"

#ifndef VARIANT
#define VARIANT "?"
#endif

static OQS_SIG* sig_for(int p)
{
    static OQS_SIG* s[3];
    int i = p == 44 ? 0 : p == 65 ? 1 : 2;
    if (s[i] == NULL) s[i] = OQS_SIG_new(p == 44 ? "ML-DSA-44" : p == 65 ? "ML-DSA-65" : "ML-DSA-87");
    if (s[i] == NULL) { printf("liboqs: ML-DSA-%d not available\n", p); exit(2); }
    return s[i];
}
static char name[96];
const char* lib_name(void)
{
    snprintf(name, sizeof(name), "liboqs %s %s (%s)", OQS_version(), LIBOQS_COMMIT, VARIANT);
    return name;
}
void lib_init(int argc, char** argv) { (void)argc; (void)argv; OQS_init(); }

int lib_verify(int p, const uint8_t* pk, size_t npk, const uint8_t* msg, size_t nmsg, const uint8_t* ctx,
               size_t nctx, const uint8_t* sig, size_t nsig)
{
    if (npk != sig_for(p)->length_public_key) return R_NOT_CALLED;
    return OQS_SIG_verify_with_ctx_str(sig_for(p), msg, nmsg, sig, nsig, ctx, nctx, pk) == OQS_SUCCESS ? R_OK
                                                                                                        : R_REJECTED;
}
