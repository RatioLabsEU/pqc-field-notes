/* Botan adapter for slhdsa_harness.h (development branch, commit pinned in run.sh; modules slh_dsa_sha2 and
 * slh_dsa_shake).
 *
 * Public interface: botan/slh_dsa.h (alias of botan/sphincsplus.h), botan/pubkey.h (PK_Signer, PK_Verifier) and
 * botan/rng.h (RandomNumberGenerator, for a generator of our own).
 *   - Key generation: SLH_DSA_PrivateKey(rng, parameters). There is no key generation from a seed; the adapter passes
 *     its own generator, which returns SK.seed, SK.prf and PK.seed in the order the constructor asks for them
 *     (sphincsplus.cpp, "FIPS 205, Algorithm 21": sk_seed, sk_prf and pub_seed, n bytes each). If it asks for anything
 *     else, error.
 *   - Signing: PK_Signer(key, rng, "Deterministic") or "Randomized"; in the randomized mode the generator returns the
 *     addrnd of the vector (sign() asks for n bytes), so both kinds of signature are compared byte by byte.
 *   - Context: in sphincsplus.cpp the context is initialised empty, with a comment "TODO: add API for context"; there
 *     is no way to pass one. Vectors with a non-empty context are no interface. There is no HashSLH-DSA either
 *     ("TODO: pre-hash mode"), and no internal interface.
 *   - Verification: PK_Verifier(public key, "").verify_message(msg, sig) returns true if valid. A public key of the
 *     wrong length makes the constructor throw Decoding_Error: counted as a rejection.
 * Any exception while signing or verifying counts as an error or a rejection and is printed.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <botan/slh_dsa.h>
#include <botan/pubkey.h>
#include <botan/rng.h>
#include <botan/version.h>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>
#include "slhdsa_harness.h"

namespace {

/* Test generator: returns a fixed buffer, in order, and records whether it is asked for more than was prepared. */
class Fixed_RNG final : public Botan::RandomNumberGenerator {
   public:
      void prepare(const uint8_t* b, size_t n) { m_buf.assign(b, b + n); m_pos = 0; m_overrun = false; }
      bool used_up() const { return m_pos == m_buf.size(); }
      bool overrun() const { return m_overrun; }
      bool accepts_input() const override { return false; }
      std::string name() const override { return "Fixed_RNG"; }
      void clear() override {}
      bool is_seeded() const override { return true; }

   protected:
      void fill_bytes_with_input(std::span<uint8_t> out, std::span<const uint8_t> in) override {
         (void)in;
         for(auto& b : out) {
            if(m_pos < m_buf.size()) {
               b = m_buf[m_pos++];
            } else {
               b = 0;
               m_overrun = true;
            }
         }
      }

   private:
      std::vector<uint8_t> m_buf;
      size_t m_pos = 0;
      bool m_overrun = false;
};

Fixed_RNG fixed_rng;
long exceptions = 0;

}  // namespace

const char* lib_name(void) {
   static std::string n = std::string("Botan ") + Botan::short_version_string();
   return n.c_str();
}
void lib_init(int argc, char** argv) { (void)argc; (void)argv; }

int lib_supports(const param_set_t* j) {
   try {
      return Botan::SLH_DSA_Parameters::create(std::string_view(j->name)).is_available() ? 1 : 0;
   } catch(const std::exception&) {
      return 0;
   }
}

int lib_keygen(const param_set_t* j, const vector_t* v, uint8_t* pk, uint8_t* sk) {
   try {
      fixed_rng.prepare(v->seed, v->nseed);
      Botan::SLH_DSA_PrivateKey key(fixed_rng, Botan::SLH_DSA_Parameters::create(std::string_view(j->name)));
      if(!fixed_rng.used_up() || fixed_rng.overrun()) {
         printf("  (Botan: key generation asked for randomness differently)\n");
         return 0;
      }
      const auto s = key.private_key_bits();
      const auto p = key.public_key_bits();
      if(s.size() != j->nsk || p.size() != j->npk) return 0;
      memcpy(sk, s.data(), s.size());
      memcpy(pk, p.data(), p.size());
      return 1;
   } catch(const std::exception& e) {
      exceptions++;
      printf("  (Botan: exception during key generation: %s)\n", e.what());
      return 0;
   }
}

int lib_sign(const param_set_t* j, const vector_t* v, uint8_t* sig, size_t* nsig) {
   if(v->internal || v->prehash || v->nctx != 0) return NO_INTERFACE;
   try {
      Botan::SLH_DSA_PrivateKey key(std::span<const uint8_t>(v->sk, v->nsk), Botan::SLH_DSA_Parameters::create(std::string_view(j->name)));
      if(v->det == 1) fixed_rng.prepare(nullptr, 0);
      else fixed_rng.prepare(v->addrnd, v->naddrnd);
      Botan::PK_Signer signer(key, fixed_rng, v->det == 1 ? "Deterministic" : "Randomized");
      const auto s = signer.sign_message(v->msg, v->nmsg, fixed_rng);
      if(!fixed_rng.used_up() || fixed_rng.overrun()) {
         printf("  (Botan: signing asked for randomness differently) tcId=%s\n", v->tcid);
         return 0;
      }
      memcpy(sig, s.data(), s.size());
      *nsig = s.size();
      return SIG_FIXED;
   } catch(const std::exception& e) {
      exceptions++;
      printf("  (Botan: exception while signing tcId=%s: %s)\n", v->tcid, e.what());
      return 0;
   }
}

int lib_verify(const param_set_t* j, const vector_t* v, const uint8_t* sig, size_t nsig) {
   if(v->internal || v->prehash || v->nctx != 0) return NO_INTERFACE;
   try {
      Botan::SLH_DSA_PublicKey key(std::span<const uint8_t>(v->pk, v->npk), Botan::SLH_DSA_Parameters::create(std::string_view(j->name)));
      Botan::PK_Verifier verifier(key, "");
      return verifier.verify_message(v->msg, v->nmsg, sig, nsig) ? 1 : 0;
   } catch(const std::exception& e) {
      exceptions++;
      printf("  (Botan: exception while verifying tcId=%s: %s)\n", v->tcid, e.what());
      return 0;
   }
}
