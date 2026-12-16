/* libgcrypt: two self-contained checks for ML-DSA and ML-KEM.  No test vectors needed.
 *
 *   gcc -O2 poc.c $(libgcrypt-config --cflags --libs) -o poc && ./poc
 *
 * 1. ML-DSA with an empty context string: sign and verify through gcry_pk_sign / gcry_pk_verify.
 * 2. ML-KEM-768: encapsulate to a key with a coefficient >= q, and decapsulate with a key whose stored hash
 *    of the encapsulation key has been altered.  FIPS 203 (sections 7.2 and 7.3) requires both to be rejected.
 */
#include <gcrypt.h>
#include <stdio.h>
#include <string.h>

static const char* str(gcry_error_t e) { return e ? gpg_strerror(e) : "success"; }

int main(void)
{
    static const unsigned char msg[] = "message";
    static const unsigned char pre_msg[] = "\0\0message";       /* 0x00, context length 0, message */
    gcry_sexp_t parms, key, pk, sk, data, sig;
    gcry_error_t e;

    printf("libgcrypt %s\n\n", gcry_check_version(NULL));
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);

    /* ---- 1. ML-DSA-44 ---- */
    static const unsigned char seed[32] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    gcry_sexp_build(&parms, NULL, "(genkey(dilithium2(S%b)))", 32, seed);   /* fixed seed: the run is reproducible */
    e = gcry_pk_genkey(&key, parms);
    if (e) { printf("ML-DSA key generation failed: %s\n", str(e)); return 1; }
    pk = gcry_sexp_find_token(key, "public-key", 0);
    sk = gcry_sexp_find_token(key, "private-key", 0);

    gcry_sexp_build(&data, NULL, "(data(raw)(value%b)(label%b))", 7, msg, 3, "ctx");
    e = gcry_pk_sign(&sig, data, sk);
    printf("ML-DSA, context \"ctx\":          sign: %-14s", str(e));
    printf(" verify: %s\n", e ? "-" : str(gcry_pk_verify(sig, data, pk)));

    gcry_sexp_build(&data, NULL, "(data(raw)(value%b))", 7, msg);
    e = gcry_pk_sign(&sig, data, sk);
    printf("ML-DSA, no label:               sign: %-14s   <- expected: success (empty context)\n", str(e));

    gcry_sexp_build(&data, NULL, "(data(raw)(value%b)(label%b))", 7, msg, 0, "");
    e = gcry_pk_sign(&sig, data, sk);
    printf("ML-DSA, empty label:            sign: %-14s   <- expected: success (empty context)\n", str(e));

    /* A valid empty-context signature, made with the no-prefix mode and the FIPS 204 prefix added by hand. */
    gcry_sexp_build(&data, NULL, "(data(raw)(flags no-prefix)(value%b))", 9, pre_msg);
    e = gcry_pk_sign(&sig, data, sk);
    printf("ML-DSA, no-prefix + 00 00:      sign: %-14s", str(e));
    printf(" verify: %s\n", e ? "-" : str(gcry_pk_verify(sig, data, pk)));
    if (!e) {
        gcry_sexp_build(&data, NULL, "(data(raw)(value%b))", 7, msg);
        printf("  same signature, no label:                          verify: %s   <- expected: success\n",
               str(gcry_pk_verify(sig, data, pk)));
        gcry_sexp_build(&data, NULL, "(data(raw)(value%b)(label%b))", 7, msg, 0, "");
        printf("  same signature, empty label:                       verify: %s   <- expected: success\n",
               str(gcry_pk_verify(sig, data, pk)));
    }

    /* ---- 2. ML-KEM-768 ---- */
    {
        static unsigned char ek[GCRY_KEM_MLKEM768_PUBKEY_LEN], dk[GCRY_KEM_MLKEM768_SECKEY_LEN];
        static unsigned char ct[GCRY_KEM_MLKEM768_ENCAPS_LEN], ss[32], ss2[32];
        printf("\n");
        e = gcry_kem_keypair(GCRY_KEM_MLKEM768, ek, sizeof ek, dk, sizeof dk);
        if (e) { printf("ML-KEM key generation failed: %s\n", str(e)); return 1; }
        e = gcry_kem_encap(GCRY_KEM_MLKEM768, ek, sizeof ek, ct, sizeof ct, ss, sizeof ss, NULL, 0);
        if (!e) e = gcry_kem_decap(GCRY_KEM_MLKEM768, dk, sizeof dk, ct, sizeof ct, ss2, sizeof ss2, NULL, 0);
        printf("ML-KEM-768, untouched keys:                 %s, secrets %s\n", str(e), memcmp(ss, ss2, 32) ? "DIFFER" : "match");

        /* First coefficient of the encapsulation key set to 0xFFF = 4095 >= q = 3329. */
        ek[0] = 0xFF; ek[1] |= 0x0F;
        e = gcry_kem_encap(GCRY_KEM_MLKEM768, ek, sizeof ek, ct, sizeof ct, ss, sizeof ss, NULL, 0);
        printf("ML-KEM-768, encap, coefficient 4095 in ek:   %-14s   <- expected: an error (modulus check)\n", str(e));

        /* The decapsulation key is  dk_pke || ek || H(ek) || z ;  flip one bit of H(ek). */
        dk[sizeof dk - 64] ^= 1;
        e = gcry_kem_decap(GCRY_KEM_MLKEM768, dk, sizeof dk, ct, sizeof ct, ss2, sizeof ss2, NULL, 0);
        printf("ML-KEM-768, decap, H(ek) altered in dk:      %-14s   <- expected: an error (hash check)\n", str(e));
    }
    return 0;
}
