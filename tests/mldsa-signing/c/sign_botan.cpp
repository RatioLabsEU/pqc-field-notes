// Botan (development branch at 3a5a820fa54e) adapter for sign_harness.h. Public interface:
//   Botan::ML_DSA_PrivateKey(std::span<const uint8_t> sk, ML_DSA_Mode): according to dilithium.h it takes the 32-byte
//     seed or the FIPS 204 expanded private key (as well as the RFC 9881 encodings); it throws an exception if it
//     cannot decode it.
//   Botan::PK_Signer(key, rng, PK_Signature_Options().with_context(ctx).with_deterministic_signature(...)) and
//     sign_message(msg, rng): PK_Signature_Options (pk_options.h, API 3.14) takes the ML-DSA context and deterministic
//     signing. If the vector has an rnd, signing is done in randomized mode with a RandomNumberGenerator of our own (a
//     public class of rng.h) that hands out that rnd; the adapter checks that signing asked for it exactly once
//     (32 bytes).
//   public_key_bits(): the derived public key, which the harness compares.
//   There is no external-mu signing: the "Internal" vectors are "no interface".
// Any exception counts as a rejection, with its text as the reason.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#include <botan/ml_dsa.h>
#include <botan/pk_options.h>
#include <botan/pubkey.h>
#include <botan/rng.h>
#include <botan/system_rng.h>
#include <span>
#include <vector>
extern "C" {
#include "sign_harness.h"
}

namespace {

// Generator that hands out a fixed rnd on the first request for 32 bytes and counts the requests.
class Fixed_Rnd final : public Botan::RandomNumberGenerator {
   public:
      explicit Fixed_Rnd(const uint8_t* rnd) : m_rnd(rnd) {}
      bool accepts_input() const override { return false; }
      std::string name() const override { return "fixed rnd"; }
      void clear() override {}
      bool is_seeded() const override { return true; }
      int requests = 0, served = 0;

   protected:
      void fill_bytes_with_input(std::span<uint8_t> out, std::span<const uint8_t> in) override {
         (void)in;
         if(out.empty()) {
            return;
         }
         requests++;
         if(out.size() == 32 && served == 0) {
            std::copy(m_rnd, m_rnd + 32, out.begin());
            served++;
         } else {
            Botan::system_rng().randomize(out);
         }
      }

   private:
      const uint8_t* m_rnd;
};

}  // namespace

const char* lib_name(void) { return "Botan"; }
void lib_init(int, char**) {}

int lib_sign(int p, const vector_t* v, output_t* s) {
   if(v->use_mu) {
      snprintf(s->reason, sizeof(s->reason), "no external-mu signing");
      return NO_INTERFACE;
   }
   try {
      const auto mode = p == 44 ? Botan::ML_DSA_Mode::ML_DSA_4x4
                      : p == 65 ? Botan::ML_DSA_Mode::ML_DSA_6x5 : Botan::ML_DSA_Mode::ML_DSA_8x7;
      Botan::ML_DSA_PrivateKey key(std::span<const uint8_t>(v->key, v->nkey), mode);
      const auto pk = key.public_key_bits();
      if(pk.size() <= sizeof(s->pk)) {
         std::copy(pk.begin(), pk.end(), s->pk);
         s->npk = pk.size();
      }
      Botan::PK_Signature_Options op;
      if(v->has_ctx) {
         op = op.with_context(std::span<const uint8_t>(v->ctx, v->nctx));
      }
      const bool deterministic = v->nrnd == 0;
      op = op.with_deterministic_signature(deterministic);
      Fixed_Rnd rng(v->nrnd == 32 ? v->rnd : SH_ZEROS);
      Botan::PK_Signer signer(key, rng, op);
      const auto sig = signer.sign_message(std::span<const uint8_t>(v->msg, v->nmsg), rng);
      if(sig.size() > sizeof(s->sig)) {
         snprintf(s->reason, sizeof(s->reason), "signature too long");
         return REJECTED;
      }
      std::copy(sig.begin(), sig.end(), s->sig);
      s->nsig = sig.size();
      if(!deterministic && !(rng.requests == 1 && rng.served == 1)) {
         s->randomized = 1;
         printf("  (Botan: signing asked for randomness %d times; treated as random)\n", rng.requests);
      }
      if(deterministic && rng.requests != 0) {
         printf("  (Botan: deterministic signing asked for randomness %d times)\n", rng.requests);
      }
      return SIGNED;
   } catch(const std::exception& e) {
      snprintf(s->reason, sizeof(s->reason), "exception: %s", e.what());
      return REJECTED;
   }
}
