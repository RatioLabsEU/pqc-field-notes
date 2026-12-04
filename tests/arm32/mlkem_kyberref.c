/* Adapter of the pq-crystals reference code (kyber/ref, FIPS 203 version) for mlkem_full_harness.h.
 *
 * Interface of ref/api.h, built three times (KYBER_K = 2, 3, 4) with its namespace pqcrystals_kyberNNN_ref_:
 *   keypair_derand(pk, sk, coins[64]), enc_derand(ct, ss, pk, coins[32]), dec(ss, ct, sk)
 * The three always return 0 (kem.c): the reference code does not perform the input checks of FIPS 203 §7.2 and §7.3
 * (modulus of ek, hash of ek inside dk). So here "the library rejects it" can never happen: an invalid vector of the
 * right length is passed and, if it returns 0, counts as accepted.
 * The arguments are fixed-size arrays without a length: a vector with another length cannot be passed and comes out
 * as "the adapter did not call the library" (R_NOT_CALLED), not as a rejection.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include "api.h"
#include "mlkem_full_harness.h"

#ifndef VARIANT
#define VARIANT "?"
#endif

static char name[96];
const char* lib_name(void)
{
    snprintf(name, sizeof(name), "pq-crystals kyber/ref %s (%s)", KYBER_COMMIT, VARIANT);
    return name;
}
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

#define CALL(p, f, ...)                                                                                        \
    ((p) == 512 ? pqcrystals_kyber512_ref_##f(__VA_ARGS__)                                                     \
                : (p) == 768 ? pqcrystals_kyber768_ref_##f(__VA_ARGS__) : pqcrystals_kyber1024_ref_##f(__VA_ARGS__))

int lib_keygen(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, uint8_t* dk, size_t* ndk)
{
    if (ns != 64) return R_NOT_CALLED;
    if (CALL(p, keypair_derand, ek, dk, seed) != 0) return R_REJECTED;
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
    if (nek != (size_t)MK_EK(p) || nm != 32) return R_NOT_CALLED;
    if (CALL(p, enc_derand, c, K, ek, m) != 0) return R_REJECTED;
    *nc = MK_CT(p);
    return R_OK;
}

int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K)
{
    if (ndk != (size_t)MK_DK(p) || nc != (size_t)MK_CT(p)) return R_NOT_CALLED;
    return CALL(p, dec, K, c, dk) == 0 ? R_OK : R_REJECTED;
}

void lib_end(int p) { (void)p; }
