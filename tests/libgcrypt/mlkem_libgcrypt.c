/* libgcrypt adapter for mlkem_harness.h.
 *
 * Interface (gcrypt.h): gcry_kem_genkey(algo, pubkey, pubkey_len, seckey, seckey_len, seed, seed_len),
 * gcry_kem_encap(algo, pubkey, pubkey_len, ciphertext, ciphertext_len, shared, shared_len, optional, optional_len)
 * and gcry_kem_decap(algo, seckey, seckey_len, ciphertext, ciphertext_len, shared, shared_len, optional,
 * optional_len). All three return 0 on success (gcry_error_t). The "optional" argument of gcry_kem_encap carries the
 * 32 bytes of encapsulation randomness, which lets the harness compare the ciphertext and the shared secret.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <gcrypt.h>
#include "mlkem_harness.h"

static int algo(int p) { return p == 512 ? GCRY_KEM_MLKEM512 : p == 768 ? GCRY_KEM_MLKEM768 : GCRY_KEM_MLKEM1024; }
#if GCRYPT_VERSION_NUMBER >= 0x010c00
static size_t len_pk(int p) { return p == 512 ? 800 : p == 768 ? 1184 : 1568; }
static size_t len_sk(int p) { return p == 512 ? 1632 : p == 768 ? 2400 : 3168; }
#endif
static size_t len_ct(int p) { return p == 512 ? 768 : p == 768 ? 1088 : 1568; }

const char* lib_name(void) { return getenv("GCRY_NAME") ? getenv("GCRY_NAME") : "libgcrypt"; }
void lib_init(int argc, char** argv)
{
    (void)argc; (void)argv;
    gcry_check_version(NULL);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
}

int lib_seed(int p, const uint8_t* seed, uint8_t* ek, size_t* nek, const uint8_t* c, size_t nc, uint8_t* K)
{
#if GCRYPT_VERSION_NUMBER < 0x010c00
    /* 1.11 has no gcry_kem_genkey: there is no interface to make a key from a seed. */
    (void)p; (void)seed; (void)ek; (void)nek; (void)c; (void)nc; (void)K;
    return -1;
#else
    static uint8_t sk[3168];
    if (gcry_kem_genkey(algo(p), ek, len_pk(p), sk, len_sk(p), seed, 64) != 0) return 0;
    *nek = len_pk(p);
    return gcry_kem_decap(algo(p), sk, len_sk(p), c, nc, K, 32, NULL, 0) == 0;
#endif
}

int lib_encaps(int p, const uint8_t* ek, size_t nek, const uint8_t* m, uint8_t* c, size_t* nc, uint8_t* K)
{
    *nc = len_ct(p);
    return gcry_kem_encap(algo(p), ek, nek, c, len_ct(p), K, 32, m, 32) == 0;
}

int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K)
{
    return gcry_kem_decap(algo(p), dk, ndk, c, nc, K, 32, NULL, 0) == 0;
}
