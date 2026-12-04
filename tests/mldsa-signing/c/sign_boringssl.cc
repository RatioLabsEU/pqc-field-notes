// BoringSSL adapter for sign_harness.h. Public interface only (include/openssl/mldsa.h):
//   MLDSANN_private_key_from_seed(priv, seed, seed_len): "Returns 1 on success and 0 on allocation failure or if
//     `seed_len` is incorrect". It is the only public way to obtain a private key: there is no function to import
//     the FIPS 204 expanded private key, so the vectors of the "noseed" file are "no interface".
//   MLDSANN_sign(sig, priv, msg, msg_len, context, context_len): "following the randomized algorithm", 1 on success.
//   MLDSANN_sign_message_representative(sig, priv, msg_rep): external-mu signing, also with its own randomness.
//   MLDSANN_public_from_private + MLDSANN_marshal_public_key: the derived public key, which the harness compares.
// The public interface has no deterministic signing and no way to set rnd: s->randomized = 1, and the signatures are
// verified separately (cross_verify.c and, here, with BoringSSL's own MLDSANN_verify / _verify_message_representative).
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#include <openssl/bytestring.h>
#include <openssl/mldsa.h>
extern "C" {
#include "sign_harness.h"
}

const char* lib_name(void) { return "BoringSSL"; }
void lib_init(int, char**) {}

#define CASE(N)                                                                                          \
  {                                                                                                     \
    static MLDSA##N##_private_key priv;                                                                 \
    static MLDSA##N##_public_key pub;                                                                   \
    CBB cbb;                                                                                            \
    if (!MLDSA##N##_private_key_from_seed(&priv, v->nkey ? v->key : SH_ZEROS, v->nkey)) {               \
      snprintf(s->reason, sizeof(s->reason), "MLDSA" #N "_private_key_from_seed returns 0");           \
      return REJECTED;                                                                                  \
    }                                                                                                   \
    if (MLDSA##N##_public_from_private(&pub, &priv) && CBB_init_fixed(&cbb, s->pk, sizeof(s->pk)) &&    \
        MLDSA##N##_marshal_public_key(&cbb, &pub))                                                      \
      s->npk = CBB_len(&cbb);                                                                           \
    if (v->use_mu) {                                                                                    \
      if (!MLDSA##N##_sign_message_representative(s->sig, &priv, v->mu)) {                             \
        snprintf(s->reason, sizeof(s->reason), "MLDSA" #N "_sign_message_representative returns 0");   \
        return REJECTED;                                                                                \
      }                                                                                                 \
      s->nsig = MLDSA##N##_SIGNATURE_BYTES;                                                             \
      own_check = MLDSA##N##_verify_message_representative(&pub, s->sig, s->nsig, v->mu);              \
    } else {                                                                                            \
      if (!MLDSA##N##_sign(s->sig, &priv, v->msg, v->nmsg, v->has_ctx ? v->ctx : nullptr,               \
                           v->has_ctx ? v->nctx : 0)) {                                                 \
        snprintf(s->reason, sizeof(s->reason), "MLDSA" #N "_sign returns 0");                          \
        return REJECTED;                                                                                \
      }                                                                                                 \
      s->nsig = MLDSA##N##_SIGNATURE_BYTES;                                                             \
      own_check = MLDSA##N##_verify(&pub, s->sig, s->nsig, v->msg, v->nmsg, v->ctx, v->nctx);           \
    }                                                                                                   \
  }

int lib_sign(int p, const vector_t* v, output_t* s) {
  int own_check = 0;
  if (!v->seed) {
    snprintf(s->reason, sizeof(s->reason), "no interface to import the expanded private key");
    return NO_INTERFACE;
  }
  if (v->nrnd > 0) {
    snprintf(s->reason, sizeof(s->reason), "no public way to set rnd (signs with its own randomness)");
    return NO_INTERFACE;
  }
  if (p == 44) CASE(44) else if (p == 65) CASE(65) else CASE(87)
  s->randomized = 1;
  if (!own_check) fprintf(stdout, "  (BoringSSL: its own verification rejects the signature it has just produced)\n");
  return SIGNED;
}
