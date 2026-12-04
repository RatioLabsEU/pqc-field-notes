/* Adapter of the SPHINCS+ reference code (sphincs/sphincsplus, branch "bas/fips205", which is the FIPS 205 version of
 * the reference code; the master branch is the pre-standard SPHINCS+ 3.1) for slhdsa_harness.h.
 * It is the baseline. It is built once per parameter set (-DPARAMS=sphincs-sha2-128s, etc., "simple"), with ref/.
 *
 * Interface (ref/api.h):
 *   - crypto_sign_seed_keypair(pk, sk, seed) with seed = SK.seed || SK.prf || PK.seed.
 *   - crypto_sign_signature_derand(..., ctx, sk, addrnd): pure SLH-DSA; addrnd = NULL is deterministic signing
 *     (PK.seed). crypto_sign_signature_internal(..., pre, sk, addrnd): internal interface with an empty prefix (the
 *     ACVP M' goes whole as the message). crypto_sign_signature_prehash_derand(..., phm, DER oid, ctx, sk, addrnd).
 *   - crypto_sign_verify / _verify_internal / _verify_prehash: 0 if the signature is valid, non-zero if not.
 *   - The public key is passed without a length: one of another length is no interface.
 * All return 0 on success and -1 on error (for example a context longer than 255 bytes).
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include "api.h"
#include "params.h"
#include "slhdsa_harness.h"

#define TXT2(x) #x
#define TXT(x) TXT2(x)

static const uint8_t empty_prefix[1] = {0}; /* empty prefix of the internal interface (valid pointer, length 0) */

const char* lib_name(void) { return "sphincsplus bas/fips205 ref"; }
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

/* Only the parameter set it was built with, given by PARAMS (sphincs-sha2-128s -> SLH-DSA-SHA2-128s). */
int lib_supports(const param_set_t* j)
{
    char n[64], *p;
    const char* par = TXT(PARAMS);
    snprintf(n, sizeof(n), "SLH-DSA-%s", par + strlen("sphincs-"));
    for (p = n + 8; *p; p++)
        if (*p >= 'a' && *p <= 'z' && (p[1] != 0)) *p = (char)(*p - 32);
    return strcmp(n, j->name) == 0 && (size_t)SPX_BYTES == j->nsig && (size_t)SPX_PK_BYTES == j->npk;
}

/* DER OID of each FIPS 205 pre-hash function (2.16.840.1.101.3.4.2.x). */
static int oid(const char* h, uint8_t o[11])
{
    static const struct { const char* n; uint8_t u; } t[] = {
        {"SHA2-256", 1}, {"SHA2-384", 2}, {"SHA2-512", 3}, {"SHA2-224", 4}, {"SHA2-512/224", 5}, {"SHA2-512/256", 6},
        {"SHA3-224", 7}, {"SHA3-256", 8}, {"SHA3-384", 9}, {"SHA3-512", 10}, {"SHAKE-128", 11}, {"SHAKE-256", 12},
    };
    static const uint8_t base[10] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02};
    size_t i;
    for (i = 0; i < sizeof(t) / sizeof(t[0]); i++)
        if (strcmp(t[i].n, h) == 0) { memcpy(o, base, 10); o[10] = t[i].u; return 1; }
    return 0;
}

int lib_keygen(const param_set_t* j, const vector_t* v, uint8_t* pk, uint8_t* sk)
{
    if (v->nseed != (size_t)CRYPTO_SEEDBYTES) return 0;
    (void)j;
    return crypto_sign_seed_keypair(pk, sk, v->seed) == 0;
}

int lib_sign(const param_set_t* j, const vector_t* v, uint8_t* sig, size_t* nsig)
{
    const uint8_t* add = v->det == 1 ? NULL : v->addrnd;
    uint8_t o[11];
    int r;
    (void)j;
    if (v->nsk != (size_t)SPX_SK_BYTES) return NO_INTERFACE;
    if (v->internal) r = crypto_sign_signature_internal(sig, nsig, v->msg, v->nmsg, empty_prefix, 0, v->sk, add);
    else if (v->prehash) {
        if (!oid(v->hash, o)) return NO_INTERFACE;
        r = crypto_sign_signature_prehash_derand(sig, nsig, v->ph, v->nph, o, 11, v->ctx, v->nctx, v->sk, add);
    } else r = crypto_sign_signature_derand(sig, nsig, v->msg, v->nmsg, v->ctx, v->nctx, v->sk, add);
    return r == 0 ? SIG_FIXED : 0;
}

int lib_verify(const param_set_t* j, const vector_t* v, const uint8_t* sig, size_t nsig)
{
    uint8_t o[11];
    (void)j;
    if (v->npk != (size_t)SPX_PK_BYTES) return NO_INTERFACE;
    if (v->internal) return crypto_sign_verify_internal(sig, nsig, v->msg, v->nmsg, empty_prefix, 0, v->pk) == 0;
    if (v->prehash) {
        if (!oid(v->hash, o)) return NO_INTERFACE;
        return crypto_sign_verify_prehash(sig, nsig, v->ph, v->nph, o, 11, v->ctx, v->nctx, v->pk) == 0;
    }
    return crypto_sign_verify(sig, nsig, v->msg, v->nmsg, v->ctx, v->nctx, v->pk) == 0;
}
