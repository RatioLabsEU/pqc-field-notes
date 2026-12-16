/* libgcrypt adapter for mldsa_harness.h.
 *
 * Interface: gcry_pk_verify(signature, data, public key) with S-expressions; it returns 0 when the signature is
 * valid. The message goes in "(data (raw) (value <msg>) (label <ctx>))".
 *
 * MODE (environment variable) chooses how an empty context is passed:
 *   plain      (default) "(data (raw) (value <msg>) (label <ctx>))", with a zero-length label
 *   no-prefix  "(data (raw) (flags no-prefix) (value 00 00 <msg>))": the caller puts the two FIPS 204 prefix bytes
 *              (0x00 and the context length, 0) in front of the message. Used only for an empty context.
 * With SHOW_ERRORS set, the error text of every rejection goes to stderr.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <gcrypt.h>
#include "mldsa_harness.h"

const char* lib_name(void) { return getenv("GCRY_NAME") ? getenv("GCRY_NAME") : "libgcrypt"; }
void lib_init(int argc, char** argv)
{
    (void)argc; (void)argv;
    gcry_check_version(NULL);
    gcry_control(GCRYCTL_INITIALIZATION_FINISHED, 0);
}

int lib_verify(int p, const uint8_t* pk, size_t npk, const uint8_t* msg, size_t nmsg, const uint8_t* ctx,
               size_t nctx, const uint8_t* sig, size_t nsig)
{
    const char* name = p == 44 ? "dilithium2" : p == 65 ? "dilithium3" : "dilithium5";
    const char* mode = getenv("MODE");
    int no_prefix = mode != NULL && strcmp(mode, "no-prefix") == 0;
    gcry_sexp_t s_pk = NULL, s_data = NULL, s_sig = NULL;
    gcry_error_t e;

    e = gcry_sexp_build(&s_pk, NULL, "(public-key(%s(p%b)))", name, (int)npk, pk);
    if (!e) {
        if (nctx > 0 || !no_prefix) {
            e = gcry_sexp_build(&s_data, NULL, "(data(raw)(value%b)(label%b))", (int)nmsg, msg, (int)nctx, ctx);
        } else {
            static uint8_t prefixed[HARNESS_MAXB + 2];
            prefixed[0] = 0; prefixed[1] = 0;
            memcpy(prefixed + 2, msg, nmsg);
            e = gcry_sexp_build(&s_data, NULL, "(data(raw)(flags no-prefix)(value%b))", (int)(nmsg + 2), prefixed);
        }
    }
    if (!e) e = gcry_sexp_build(&s_sig, NULL, "(sig-val(%s(s%b)))", name, (int)nsig, sig);
    if (!e) e = gcry_pk_verify(s_sig, s_data, s_pk);
    if (e && getenv("SHOW_ERRORS")) fprintf(stderr, "rejected: %s\n", gpg_strerror(e));
    gcry_sexp_release(s_pk); gcry_sexp_release(s_data); gcry_sexp_release(s_sig);
    return e == 0;
}
