/* libgcrypt: sign and verify a zero-length message with ML-DSA-44, through the plain interface and through
 * "(flags no-prefix)" with the two FIPS 204 prefix bytes 00 00. Prints which call fails and with which error.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <gcrypt.h>
#include <stdio.h>

static const char* str(gcry_error_t e) { return e ? gpg_strerror(e) : "success"; }

int main(void)
{
    static const unsigned char seed[32] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    static const unsigned char prefix[2] = { 0, 0 };
    gcry_sexp_t parms, key, pk, sk, data, sig = NULL;
    gcry_error_t e;

    gcry_check_version(NULL);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
    gcry_sexp_build(&parms, NULL, "(genkey(dilithium2(S%b)))", 32, seed);
    e = gcry_pk_genkey(&key, parms);
    if (e) { printf("key generation: %s\n", str(e)); return 1; }
    pk = gcry_sexp_find_token(key, "public-key", 0);
    sk = gcry_sexp_find_token(key, "private-key", 0);

    e = gcry_sexp_build(&data, NULL, "(data(raw)(flags no-prefix)(value%b))", 2, prefix);
    printf("no-prefix, 00 00:   gcry_sexp_build: %s", str(e));
    if (!e) { e = gcry_pk_sign(&sig, data, sk); printf("   gcry_pk_sign: %s", str(e)); }
    if (!e) printf("   gcry_pk_verify: %s", str(gcry_pk_verify(sig, data, pk)));
    printf("\n");

    e = gcry_sexp_build(&data, NULL, "(data(raw)(value%b)(label%b))", 0, "", 0, "");
    printf("plain, empty value: gcry_sexp_build: %s", str(e));
    if (!e) {
        gcry_sexp_t sig2;
        printf("   gcry_pk_sign: %s", str(gcry_pk_sign(&sig2, data, sk)));
        if (sig) printf("   gcry_pk_verify (signature made above): %s", str(gcry_pk_verify(sig, data, pk)));
    }
    printf("\n");
    return 0;
}
