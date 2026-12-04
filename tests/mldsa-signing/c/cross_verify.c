/* Cross-verification with OpenSSL of the signatures produced by the other libraries.
 *
 * Reads the file that sign_harness.h writes with CROSS_FILE=<file>:
 *     origin|tcId|result|pk|msg|ctx|mu|sig|note      (msg "-": the signature was made over an external mu)
 * and verifies each signature with the vector's public key (EVP_PKEY_verify_message_init + EVP_PKEY_verify, with the
 * "context-string" parameter, or with "mu" = 1 if msg is "-"). It covers the libraries that only sign with their own
 * randomness (the signature cannot be compared byte for byte) and is an extra check for all the others.
 * Signatures of invalid vectors that a library accepted are verified too, and the output says whether they verify.
 *
 * Usage:  cross_verify <file> <44|65|87>
 * OpenSSL return convention: EVP_PKEY_verify returns 1 if the signature is valid.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAXB 70000
static int val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
static size_t unhex(const char* s, uint8_t* out)
{
    size_t n = 0;
    while (s[0] && s[1] && n < MAXB) {
        int a = val(s[0]), b = val(s[1]);
        if (a < 0 || b < 0) break;
        out[n++] = (uint8_t)(a * 16 + b);
        s += 2;
    }
    return n;
}

static int verify(const char* alg, const uint8_t* pk, size_t npk, int with_mu, const uint8_t* m, size_t nm,
                  const uint8_t* ctx, size_t nctx, const uint8_t* sig, size_t nsig)
{
    EVP_PKEY* key = EVP_PKEY_new_raw_public_key_ex(NULL, alg, NULL, pk, npk);
    EVP_PKEY_CTX* c = NULL;
    EVP_SIGNATURE* sa = NULL;
    OSSL_PARAM par[2];
    int one = 1, ok = 0;
    if (key == NULL) return 0;
    par[0] = with_mu ? OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_MU, &one)
                     : OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, (void*)ctx, nctx);
    par[1] = OSSL_PARAM_construct_end();
    c = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    sa = EVP_SIGNATURE_fetch(NULL, alg, NULL);
    ok = c && sa && EVP_PKEY_verify_message_init(c, sa, par) == 1 && EVP_PKEY_verify(c, sig, nsig, m, nm) == 1;
    ERR_clear_error();
    EVP_SIGNATURE_free(sa);
    EVP_PKEY_CTX_free(c);
    EVP_PKEY_free(key);
    return ok;
}

int main(int argc, char** argv)
{
    static char line[400000];
    static uint8_t pk[MAXB], msg[MAXB], ctx[MAXB], mu[MAXB], sig[MAXB];
    FILE* f = argc > 2 ? fopen(argv[1], "r") : NULL;
    int p = argc > 2 ? atoi(argv[2]) : 0;
    const char* alg = p == 44 ? "ML-DSA-44" : p == 65 ? "ML-DSA-65" : "ML-DSA-87";
    long total = 0, verified = 0, not_verified = 0, inv_verified = 0, inv_not = 0;

    if (f == NULL) { printf("usage: cross_verify <file> <44|65|87>\n"); return 2; }
    while (fgets(line, sizeof(line), f)) {
        char* c[9];
        char* q = line;
        int i, with_mu, ok;
        size_t npk, nm, nctx, nsig;
        line[strcspn(line, "\r\n")] = 0;
        for (i = 0; i < 9; i++) {
            c[i] = q;
            if (i < 8) { q = strchr(q, '|'); if (q == NULL) break; *q++ = 0; }
        }
        if (i < 8) continue;
        npk = unhex(c[3], pk);
        with_mu = strcmp(c[4], "-") == 0;
        nm = with_mu ? unhex(c[6], mu) : unhex(c[4], msg);
        nctx = unhex(c[5], ctx);
        nsig = unhex(c[7], sig);
        ok = verify(alg, pk, npk, with_mu, with_mu ? mu : msg, nm, ctx, nctx, sig, nsig);
        total++;
        if (strcmp(c[2], "valid") == 0) {
            if (ok) verified++;
            else { not_verified++; printf("  DOES NOT VERIFY       [%s] tcId=%s %s\n", c[0], c[1], c[8]); }
        } else {
            if (ok) { inv_verified++; printf("  signature of an invalid vector that DOES verify [%s] tcId=%s %s\n", c[0], c[1], c[8]); }
            else { inv_not++; printf("  signature of an invalid vector that does not verify [%s] tcId=%s %s\n", c[0], c[1], c[8]); }
        }
    }
    printf("-> cross-verification with OpenSSL, %s: %ld signatures; valid vectors: %ld verify, %ld do not; "
           "invalid vectors: %ld verify, %ld do not\n", alg, total, verified, not_verified, inv_verified, inv_not);
    return not_verified > 0;
}
