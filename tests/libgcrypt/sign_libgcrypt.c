/* libgcrypt adapter for sign_harness.h.
 *
 * Interface, with S-expressions:
 *   seed          gcry_pk_genkey with "(genkey(dilithiumN(S <32 bytes>)))"; it returns the key pair, and the harness
 *                 compares the public key with the one in the vector
 *   expanded key  "(private-key(dilithiumN(s <key>)))"
 *   signing       gcry_pk_sign with "(data(raw)(value <msg>)(label <ctx>)(random-override <rnd>))"; 32 zero bytes of
 *                 rnd give the deterministic variant
 * There is no interface to sign an external mu.
 *
 * MODE (environment variable) chooses how an empty context is passed, as in mldsa_libgcrypt.c: "plain" (default,
 * without a label) or "no-prefix" (the caller puts the two FIPS 204 prefix bytes 00 00 in front of the message).
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <gcrypt.h>
#include "sign_harness.h"

const char* lib_name(void) { return getenv("GCRY_NAME") ? getenv("GCRY_NAME") : "libgcrypt"; }
void lib_init(int argc, char** argv)
{
    (void)argc; (void)argv;
    gcry_check_version(NULL);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
}

static int rejected(output_t* s, const char* where, gcry_error_t e)
{
    snprintf(s->reason, sizeof(s->reason), "%s: %s", where, gpg_strerror(e));
    return REJECTED;
}

/* Copy the value of parameter "name" (p or s) of the S-expression into buf; returns its length, 0 if absent. */
static size_t parameter(gcry_sexp_t x, const char* name, uint8_t* buf, size_t max)
{
    gcry_sexp_t l = gcry_sexp_find_token(x, name, 0);
    size_t n = 0;
    const char* d = l ? gcry_sexp_nth_data(l, 1, &n) : NULL;
    if (d == NULL || n > max) n = 0; else memcpy(buf, d, n);
    gcry_sexp_release(l);
    return n;
}

int lib_sign(int p, const vector_t* v, output_t* s)
{
    const char* alg = p == 44 ? "dilithium2" : p == 65 ? "dilithium3" : "dilithium5";
    const char* mode = getenv("MODE");
    int no_prefix = mode != NULL && strcmp(mode, "no-prefix") == 0;
    const uint8_t* rnd = v->nrnd == 32 ? v->rnd : SH_ZEROS;
    gcry_sexp_t gen = NULL, pair = NULL, sk = NULL, pub = NULL, data = NULL, sig = NULL;
    static uint8_t prefixed[SH_MAXB + 2];
    gcry_error_t e;
    int r = REJECTED;

    if (v->use_mu) { snprintf(s->reason, sizeof(s->reason), "no external mu"); return NO_INTERFACE; }
    if (v->seed) {
        e = gcry_sexp_build(&gen, NULL, "(genkey(%s(S%b)))", alg, (int)v->nkey, v->nkey ? v->key : SH_ZEROS);
        if (!e) e = gcry_pk_genkey(&pair, gen);
        if (e) { r = rejected(s, "gcry_pk_genkey", e); goto end; }
        sk = gcry_sexp_find_token(pair, "private-key", 0);
        pub = gcry_sexp_find_token(pair, "public-key", 0);
        if (pub) s->npk = parameter(pub, "p", s->pk, sizeof(s->pk));
    } else {
        e = gcry_sexp_build(&sk, NULL, "(private-key(%s(s%b)))", alg, (int)v->nkey, v->nkey ? v->key : SH_ZEROS);
        if (e) { r = rejected(s, "gcry_sexp_build (key)", e); goto end; }
    }

    if (v->nctx > 0) {
        e = gcry_sexp_build(&data, NULL, "(data(raw)(value%b)(label%b)(random-override%b))", (int)v->nmsg, v->msg,
                            (int)v->nctx, v->ctx, 32, rnd);
    } else if (no_prefix) {
        prefixed[0] = 0; prefixed[1] = 0;
        memcpy(prefixed + 2, v->msg, v->nmsg);
        e = gcry_sexp_build(&data, NULL, "(data(raw)(flags no-prefix)(value%b)(random-override%b))",
                            (int)(v->nmsg + 2), prefixed, 32, rnd);
    } else {
        e = gcry_sexp_build(&data, NULL, "(data(raw)(value%b)(random-override%b))", (int)v->nmsg, v->msg, 32, rnd);
    }
    if (e) { r = rejected(s, "gcry_sexp_build (data)", e); goto end; }
    e = gcry_pk_sign(&sig, data, sk);
    if (e) { r = rejected(s, "gcry_pk_sign", e); goto end; }
    s->nsig = parameter(sig, "s", s->sig, sizeof(s->sig));
    if (s->nsig == 0) { snprintf(s->reason, sizeof(s->reason), "no signature in the result"); goto end; }
    r = SIGNED;
end:
    gcry_sexp_release(gen); gcry_sexp_release(pair); gcry_sexp_release(sk); gcry_sexp_release(pub);
    gcry_sexp_release(data); gcry_sexp_release(sig);
    return r;
}
