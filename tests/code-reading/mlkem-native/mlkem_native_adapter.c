/* Adapter for stand-alone mlkem-native (without liboqs or AWS-LC) for common/mlkem_full_harness.h.
 *
 * It uses only the public interface of mlkem/mlkem_native.h: keypair_derand, enc_derand, dec, check_pk and check_sk,
 * in three single-level builds (512, 768, 1024) with the default prefix PQCP_MLKEM_NATIVE_MLKEM<level>_.
 * The interface takes fixed-size arrays: a vector with another length of seed, key or ciphertext cannot be passed to
 * it and is counted as "the adapter did not call the library" (R_NOT_CALLED), not as a rejection by the library.
 *
 * enc_derand and dec are called directly, without check_pk/check_sk before them: this measures what the library does
 * on its own. check_pk and check_sk are also called separately, and the adapter counts whether they agree with
 * enc_derand and dec.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <sys/random.h>
#include "mlkem_full_harness.h"

#ifndef VARIANT
#define VARIANT "?"
#endif

#define MLK_CONFIG_PARAMETER_SET 512
#include "mlkem_native.h"
#undef MLK_H
#undef MLK_CONFIG_H
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_DEFAULT_NAMESPACE_PREFIX
#define MLK_CONFIG_PARAMETER_SET 768
#include "mlkem_native.h"
#undef MLK_H
#undef MLK_CONFIG_H
#undef MLK_CONFIG_PARAMETER_SET
#undef MLK_DEFAULT_NAMESPACE_PREFIX
#define MLK_CONFIG_PARAMETER_SET 1024
#include "mlkem_native.h"

/* Only needed by keypair() and enc(), which this adapter does not use; provided so that it links. */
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

#define CALL(p, f, ...)                                                                                   \
    ((p) == 512 ? PQCP_MLKEM_NATIVE_MLKEM512_##f(__VA_ARGS__)                                              \
                : (p) == 768 ? PQCP_MLKEM_NATIVE_MLKEM768_##f(__VA_ARGS__) : PQCP_MLKEM_NATIVE_MLKEM1024_##f(__VA_ARGS__))

static long chk_pk_n, chk_pk_rej, chk_pk_differs, chk_sk_n, chk_sk_rej, chk_sk_differs;
static int last_code;

static char name[96];
const char* lib_name(void)
{
    snprintf(name, sizeof(name), "mlkem-native %s (%s)", MLKN_COMMIT, VARIANT);
    return name;
}
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

int lib_keygen(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, uint8_t* dk, size_t* ndk)
{
    if (ns != 64) return R_NOT_CALLED;
    last_code = CALL(p, keypair_derand, ek, dk, seed);
    if (last_code != 0) return R_REJECTED;
    *nek = MK_EK(p);
    *ndk = MK_DK(p);
    return R_OK;
}

int lib_seed(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, const uint8_t* c, size_t nc,
             uint8_t* K)
{
    static uint8_t dk[4096];
    if (ns != 64) return R_NOT_CALLED;
    if (CALL(p, keypair_derand, ek, dk, seed) != 0) return R_REJECTED;
    *nek = MK_EK(p);
    if (nc != (size_t)MK_CT(p)) return R_NOT_CALLED; /* dec takes the ciphertext with a fixed length */
    return CALL(p, dec, K, c, dk) == 0 ? R_OK : R_REJECTED;
}

int lib_encaps(int p, const uint8_t* ek, size_t nek, const uint8_t* m, size_t nm, uint8_t* c, size_t* nc, uint8_t* K)
{
    int r, cpk;
    if (nek != (size_t)MK_EK(p) || nm != 32) return R_NOT_CALLED;
    cpk = CALL(p, check_pk, ek) == 0;
    r = CALL(p, enc_derand, c, K, ek, m) == 0;
    chk_pk_n++; chk_pk_rej += !cpk; chk_pk_differs += cpk != r;
    if (!r) return R_REJECTED;
    *nc = MK_CT(p);
    return R_OK;
}

int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K)
{
    int r, csk;
    if (ndk != (size_t)MK_DK(p) || nc != (size_t)MK_CT(p)) return R_NOT_CALLED;
    csk = CALL(p, check_sk, dk) == 0;
    r = CALL(p, dec, K, c, dk) == 0;
    chk_sk_n++; chk_sk_rej += !csk; chk_sk_differs += csk != r;
    return r ? R_OK : R_REJECTED;
}

void lib_end(int p)
{
    (void)p;
    printf("  check_pk: %ld calls, %ld rejections, %ld times different from enc_derand | check_sk: %ld calls, %ld rejections, "
           "%ld times different from dec\n", chk_pk_n, chk_pk_rej, chk_pk_differs, chk_sk_n, chk_sk_rej, chk_sk_differs);
}
