/* SymCrypt adapter for sign_harness.h (static libraries, non-FIPS build, POSIX user-mode environment, as in
 * ../major-libraries/mldsa_symcrypt.c). Public interface of inc/symcrypt.h:
 *   SymCryptMlDsakeySetValue(src, len, SYMCRYPT_MLDSAKEY_FORMAT_PRIVATE_SEED | _PRIVATE_KEY, flags = 0, key):
 *     imports the seed or the expanded private key; returns SYMCRYPT_NO_ERROR on success. flags = 0: the adapter does
 *     not ask for SYMCRYPT_FLAG_KEY_NO_FIPS, so the validations stay on.
 *   SymCryptMlDsaSign(key, msg, len, ctx, ctxlen, flags = 0, sig, siglen) and SymCryptExternalMuMlDsaSign (external mu).
 *   SymCryptMlDsakeyGetValue(..., SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY ...): the derived public key.
 *
 * SymCryptMlDsaSign has no deterministic variant: it obtains rnd by calling SymCryptCallbackRandom (lib/mldsa.c),
 * which in this environment is a callback supplied by the application (this program). To compare the signatures byte
 * for byte, the callback is "armed" just before signing with the rnd to use (32 zero bytes, or the vector's rnd), and
 * the adapter checks afterwards that the library asked exactly once for 32 bytes. If not, the signature is treated as
 * random.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <sys/random.h>
#include "symcrypt.h"
#include "sign_harness.h"

SYMCRYPT_ENVIRONMENT_POSIX_USERMODE

static const uint8_t* armed_rnd = NULL; /* rnd handed out on the next request for 32 bytes */
static int during_signing = 0, requests = 0, served = 0; /* every request made while signing is counted */

PVOID SYMCRYPT_CALL SymCryptCallbackAlloc(SIZE_T n)
{
    void* p = NULL;
    return posix_memalign(&p, SYMCRYPT_ASYM_ALIGN_VALUE, n) == 0 ? p : NULL;
}
VOID SYMCRYPT_CALL SymCryptCallbackFree(PVOID p) { free(p); }
SYMCRYPT_ERROR SYMCRYPT_CALL SymCryptCallbackRandom(PBYTE b, SIZE_T n)
{
    if (during_signing) requests++;
    if (armed_rnd != NULL && n == 32) {
        memcpy(b, armed_rnd, 32);
        served++;
        armed_rnd = NULL;
        return SYMCRYPT_NO_ERROR;
    }
    return getrandom(b, n, 0) == (ssize_t)n ? SYMCRYPT_NO_ERROR : SYMCRYPT_EXTERNAL_FAILURE;
}
PVOID SYMCRYPT_CALL SymCryptCallbackAllocateMutexFastInproc(void) { return malloc(1); }
VOID SYMCRYPT_CALL SymCryptCallbackFreeMutexFastInproc(PVOID p) { free(p); }
VOID SYMCRYPT_CALL SymCryptCallbackAcquireMutexFastInproc(PVOID p) { (void)p; }
VOID SYMCRYPT_CALL SymCryptCallbackReleaseMutexFastInproc(PVOID p) { (void)p; }

const char* lib_name(void) { return "SymCrypt"; }
void lib_init(int argc, char** argv) { (void)argc; (void)argv; SymCryptInit(); }

int lib_sign(int p, const vector_t* v, output_t* s)
{
    SYMCRYPT_MLDSA_PARAMS par = p == 44 ? SYMCRYPT_MLDSA_PARAMS_MLDSA44
                              : p == 65 ? SYMCRYPT_MLDSA_PARAMS_MLDSA65 : SYMCRYPT_MLDSA_PARAMS_MLDSA87;
    SIZE_T nsig = 0, npk = 0;
    PSYMCRYPT_MLDSAKEY k;
    SYMCRYPT_ERROR e;
    int r = REJECTED;

    if (SymCryptMlDsaSizeofSignatureFromParams(par, &nsig) != SYMCRYPT_NO_ERROR ||
        SymCryptMlDsaSizeofKeyFormatFromParams(par, SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY, &npk) != SYMCRYPT_NO_ERROR) {
        snprintf(s->reason, sizeof(s->reason), "sizes");
        return REJECTED;
    }
    k = SymCryptMlDsakeyAllocate(par);
    if (k == NULL) { snprintf(s->reason, sizeof(s->reason), "SymCryptMlDsakeyAllocate"); return REJECTED; }
    e = SymCryptMlDsakeySetValue(v->nkey ? v->key : SH_ZEROS, v->nkey,
                                 v->seed ? SYMCRYPT_MLDSAKEY_FORMAT_PRIVATE_SEED : SYMCRYPT_MLDSAKEY_FORMAT_PRIVATE_KEY,
                                 0, k);
    if (e != SYMCRYPT_NO_ERROR) { snprintf(s->reason, sizeof(s->reason), "SymCryptMlDsakeySetValue error %d", (int)e); goto done; }
    if (SymCryptMlDsakeyGetValue(k, s->pk, npk, SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY, 0) == SYMCRYPT_NO_ERROR) s->npk = npk;

    requests = served = 0;
    armed_rnd = v->nrnd == 32 ? v->rnd : SH_ZEROS;
    during_signing = 1;
    if (v->use_mu)
        e = SymCryptExternalMuMlDsaSign(k, v->mu, v->nmu, 0, s->sig, nsig);
    else
        e = SymCryptMlDsaSign(k, v->nmsg ? v->msg : SH_ZEROS, v->nmsg, v->nctx ? v->ctx : NULL, v->nctx, 0, s->sig, nsig);
    during_signing = 0;
    armed_rnd = NULL;
    if (e != SYMCRYPT_NO_ERROR) {
        snprintf(s->reason, sizeof(s->reason), "%s error %d", v->use_mu ? "SymCryptExternalMuMlDsaSign" : "SymCryptMlDsaSign", (int)e);
        goto done;
    }
    s->nsig = nsig;
    if (!(requests == 1 && served == 1)) {
        s->randomized = 1;
        printf("  (SymCrypt: signing asked for randomness %d times with the callback armed; treated as random)\n", requests);
    }
    r = SIGNED;
done:
    SymCryptMlDsakeyFree(k);
    return r;
}
