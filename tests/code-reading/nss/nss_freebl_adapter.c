/* NSS adapter through freebl (Kyber_NewKey, Kyber_Encapsulate, Kyber_Decapsulate from blapi.h) for
 * common/mlkem_full_harness.h.
 *
 * NOTE: freebl is NOT a public interface of NSS (blapi.h is a private header; softoken and the NSS tests use it).
 * It is used as a complement to the PK11 adapter for one reason only: it is the only place where NSS lets the caller
 * fix the encapsulation randomness, and only with the "params_ml_kemNNN_test_mode" parameter sets, which according to
 * util/kyber.h are identical to params_ml_kemNNN except that they accept that seed. With them the ciphertext and the
 * secret are compared. Everything else (seed, decapsulation) uses the normal parameter sets params_ml_kemNNN.
 * The SECItems carry the real length of the vector's bytes: freebl decides. Only the output ones are sized to fit.
 * libfreebl.a is the freebl loader: on the first call it opens libfreeblpriv3.so with PR_LoadLibrary, so the program
 * has to run with LD_LIBRARY_PATH pointing to the one of this build (otherwise everything fails with
 * PR_LOAD_LIBRARY_ERROR).
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <blapi.h>
#include <secerr.h>
#include <prerror.h>
#include "mlkem_full_harness.h"

/* Rejections grouped by vector type, freebl function that returns the error, and error code. */
static struct { char type; const char* stage; int code; long n; } errors[64];
static int nerr;
static int record_error(const char* stage)
{
    int e = PR_GetError(), i; /* freebl stores the error with PORT_SetError, which ends in PR_SetError */
    for (i = 0; i < nerr; i++)
        if (errors[i].type == harness_current_type && errors[i].stage == stage && errors[i].code == e) { errors[i].n++; return R_REJECTED; }
    if (nerr < 64) { errors[nerr].type = harness_current_type; errors[nerr].stage = stage; errors[nerr].code = e; errors[nerr++].n = 1; }
    return R_REJECTED;
}

static KyberParams kp(int p) { return p == 512 ? params_ml_kem512 : p == 768 ? params_ml_kem768 : params_ml_kem1024; }
static KyberParams kp_test(int p)
{
    return p == 512 ? params_ml_kem512_test_mode : p == 768 ? params_ml_kem768_test_mode : params_ml_kem1024_test_mode;
}
static SECItem it(const uint8_t* d, size_t n)
{
    SECItem x;
    x.type = siBuffer; x.data = (unsigned char*)d; x.len = (unsigned)n;
    return x;
}

const char* lib_name(void) { return "NSS freebl " NSS_COMMIT; }
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

int lib_keygen(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, uint8_t* dk, size_t* ndk)
{
    SECItem s = it(seed, ns), sk = it(dk, MK_DK(p)), pk = it(ek, MK_EK(p));
    PR_SetError(0, 0);
    if (Kyber_NewKey(kp(p), &s, &sk, &pk) != SECSuccess) return record_error("Kyber_NewKey");
    *nek = pk.len; *ndk = sk.len;
    return R_OK;
}

int lib_seed(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, const uint8_t* c, size_t nc,
             uint8_t* K)
{
    static uint8_t dk[4096];
    SECItem s = it(seed, ns), sk = it(dk, MK_DK(p)), pk = it(ek, MK_EK(p)), ct = it(c, nc), ss = it(K, 32);
    PR_SetError(0, 0);
    if (Kyber_NewKey(kp(p), &s, &sk, &pk) != SECSuccess) return record_error("Kyber_NewKey");
    *nek = pk.len;
    if (Kyber_Decapsulate(kp(p), &sk, &ct, &ss) != SECSuccess) return record_error("Kyber_Decapsulate");
    return R_OK;
}

int lib_encaps(int p, const uint8_t* ek, size_t nek, const uint8_t* m, size_t nm, uint8_t* c, size_t* nc, uint8_t* K)
{
    SECItem pk = it(ek, nek), sm = it(m, nm), ct = it(c, MK_CT(p)), ss = it(K, 32);
    PR_SetError(0, 0);
    if (Kyber_Encapsulate(kp_test(p), &sm, &pk, &ct, &ss) != SECSuccess) return record_error("Kyber_Encapsulate (_test_mode)");
    *nc = ct.len;
    return R_OK;
}

int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K)
{
    SECItem sk = it(dk, ndk), ct = it(c, nc), ss = it(K, 32);
    PR_SetError(0, 0);
    if (Kyber_Decapsulate(kp(p), &sk, &ct, &ss) != SECSuccess) return record_error("Kyber_Decapsulate");
    return R_OK;
}

void lib_end(int p)
{
    int i;
    (void)p;
    printf("  freebl rejections (vector type K/D/E/X | function | error code):\n");
    for (i = 0; i < nerr; i++)
        printf("    %5ld  %c | %s | %d%s\n", errors[i].n, errors[i].type, errors[i].stage, errors[i].code,
               errors[i].code == SEC_ERROR_INVALID_ARGS ? " SEC_ERROR_INVALID_ARGS" : "");
    {   /* libfreebl.a is the loader: the implementation is in libfreeblpriv3.so; check which one was loaded */
        char l[600];
        int seen = 0;
        FILE* f = fopen("/proc/self/maps", "r");
        while (f && fgets(l, sizeof(l), f))
            if (strstr(l, "freeblpriv3") && strstr(l, "r-xp")) { printf("  loaded: %s", strchr(l, '/') ? strchr(l, '/') : l); seen = 1; }
        if (f) fclose(f);
        if (!seen) printf("  loaded: NO libfreeblpriv3 (the freebl loader did not find the implementation)\n");
    }
}
