/* liboqs adapter for mlkem_full_harness.h (all the Wycheproof ML-KEM files).
 *
 * Public interface of oqs/kem.h; the functions return OQS_SUCCESS (0) on success:
 *   OQS_KEM_keypair_derand(kem, pk, sk, seed)      seed = d||z, 64 bytes
 *   OQS_KEM_encaps_derand(kem, ct, ss, pk, m)       m = 32 bytes
 *   OQS_KEM_decaps(kem, ss, ct, sk)
 * The keys, the seed, m and the ciphertext are fixed-length byte strings (kem->length_*) without a length parameter:
 * a vector with another length cannot be passed and comes out as "the adapter did not call the library" (R_NOT_CALLED).
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <oqs/oqs.h>
#include "mlkem_full_harness.h"

#ifndef VARIANT
#define VARIANT "?"
#endif

static OQS_KEM* kem(int p)
{
    static OQS_KEM* k[3];
    int i = p == 512 ? 0 : p == 768 ? 1 : 2;
    if (k[i] == NULL) k[i] = OQS_KEM_new(p == 512 ? "ML-KEM-512" : p == 768 ? "ML-KEM-768" : "ML-KEM-1024");
    if (k[i] == NULL) { printf("liboqs: ML-KEM-%d not available\n", p); exit(2); }
    return k[i];
}
static char name[96];
const char* lib_name(void)
{
    snprintf(name, sizeof(name), "liboqs %s %s (%s)", OQS_version(), LIBOQS_COMMIT, VARIANT);
    return name;
}
void lib_init(int argc, char** argv) { (void)argc; (void)argv; OQS_init(); }

int lib_keygen(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, uint8_t* dk, size_t* ndk)
{
    if (ns != kem(p)->length_keypair_seed) return R_NOT_CALLED;
    if (OQS_KEM_keypair_derand(kem(p), ek, dk, seed) != OQS_SUCCESS) return R_REJECTED;
    *nek = kem(p)->length_public_key;
    *ndk = kem(p)->length_secret_key;
    return R_OK;
}

int lib_seed(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, const uint8_t* c, size_t nc,
             uint8_t* K)
{
    static uint8_t dk[4096];
    if (ns != kem(p)->length_keypair_seed) return R_NOT_CALLED;
    if (OQS_KEM_keypair_derand(kem(p), ek, dk, seed) != OQS_SUCCESS) return R_REJECTED;
    *nek = kem(p)->length_public_key;
    if (nc != kem(p)->length_ciphertext) return R_NOT_CALLED;
    return OQS_KEM_decaps(kem(p), K, c, dk) == OQS_SUCCESS ? R_OK : R_REJECTED;
}

int lib_encaps(int p, const uint8_t* ek, size_t nek, const uint8_t* m, size_t nm, uint8_t* c, size_t* nc, uint8_t* K)
{
    if (nek != kem(p)->length_public_key || nm != kem(p)->length_encaps_seed) return R_NOT_CALLED;
    if (OQS_KEM_encaps_derand(kem(p), c, K, ek, m) != OQS_SUCCESS) return R_REJECTED;
    *nc = kem(p)->length_ciphertext;
    return R_OK;
}

int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K)
{
    if (ndk != kem(p)->length_secret_key || nc != kem(p)->length_ciphertext) return R_NOT_CALLED;
    return OQS_KEM_decaps(kem(p), K, c, dk) == OQS_SUCCESS ? R_OK : R_REJECTED;
}

void lib_end(int p) { (void)p; }
