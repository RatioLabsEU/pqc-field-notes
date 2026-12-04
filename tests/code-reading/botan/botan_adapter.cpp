// Botan adapter for common/mlkem_full_harness.h. Public interface only: ML_KEM_PublicKey / ML_KEM_PrivateKey (aliases
// of Kyber_PublicKey / Kyber_PrivateKey in ml_kem.h) and PK_KEM_Encryptor / PK_KEM_Decryptor from pubkey.h with KDF "Raw".
//
// - Seed: the constructor ML_KEM_PrivateKey(bytes, mode) accepts the 64-byte seed d||z (and also the expanded key or
//   the RFC 9935 encoding). It is given the vector's seed as is, with its length: if the length is wrong, Botan
//   decides.
// - Encapsulation: the randomness m is fixed with our own generator (a public subclass of RandomNumberGenerator) that
//   hands out the vector's 32 bytes; this way the ciphertext and the secret are compared too.
// - The adapter discards no input: all of them reach Botan, with their length.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#include <botan/ml_kem.h>
#include <botan/pubkey.h>
#include <botan/rng.h>
#include <botan/system_rng.h>
#include <botan/version.h>
#include <cstring>
#include <map>
#include <span>
#include <stdexcept>
#include <string>
#include <vector>
#include "mlkem_full_harness.h"

namespace {

// Hands out exactly the bytes it is given; if more are requested, it throws (and the adapter records it).
class Fixed_Randomness final : public Botan::RandomNumberGenerator {
   public:
      explicit Fixed_Randomness(std::span<const uint8_t> b) : m_b(b.begin(), b.end()) {}
      bool accepts_input() const override { return false; }
      std::string name() const override { return "Fixed_Randomness"; }
      void clear() override {}
      bool is_seeded() const override { return true; }
      size_t remaining() const { return m_b.size() - m_pos; }

   private:
      void fill_bytes_with_input(std::span<uint8_t> out, std::span<const uint8_t> /*input*/) override {
         if(out.size() > m_b.size() - m_pos) {
            throw std::runtime_error("Fixed_Randomness: more bytes requested than were fixed");
         }
         std::memcpy(out.data(), m_b.data() + m_pos, out.size());
         m_pos += out.size();
      }
      std::vector<uint8_t> m_b;
      size_t m_pos = 0;
};

Botan::ML_KEM_Mode mode(int p) {
   return p == 512 ? Botan::ML_KEM_Mode::ML_KEM_512 : p == 768 ? Botan::ML_KEM_Mode::ML_KEM_768 : Botan::ML_KEM_Mode::ML_KEM_1024;
}

Botan::System_RNG system_rng;
long randomness_mismatch = 0;
std::map<std::string, long> exceptions;

void copy_out(const std::vector<uint8_t>& v, uint8_t* out, size_t* n) {
   std::memcpy(out, v.data(), v.size());
   *n = v.size();
}

template <typename F>
int guarded(F f) {
   try {
      return f();
   } catch(const std::exception& e) {
      exceptions[std::string(1, harness_current_type) + " | " + e.what()]++;
      return R_REJECTED;
   }
}

}  // namespace

static std::string lib_label;
const char* lib_name(void) {
   lib_label = std::string("Botan ") + Botan::short_version_cstr() + " " BOTAN_COMMIT;
   return lib_label.c_str();
}
void lib_init(int, char**) {}

int lib_keygen(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, uint8_t* dk, size_t* ndk) {
   return guarded([&] {
      Botan::ML_KEM_PrivateKey sk(std::span<const uint8_t>(seed, ns), mode(p));
      copy_out(sk.raw_public_key_bits(), ek, nek);
      const auto e = sk.formatted_raw_private_key_bits(Botan::MlPrivateKeyFormat::Expanded);
      std::memcpy(dk, e.data(), e.size());
      *ndk = e.size();
      return R_OK;
   });
}

int lib_seed(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, const uint8_t* c, size_t nc,
             uint8_t* K) {
   return guarded([&] {
      Botan::ML_KEM_PrivateKey sk(std::span<const uint8_t>(seed, ns), mode(p));
      copy_out(sk.raw_public_key_bits(), ek, nek);
      Botan::PK_KEM_Decryptor dec(sk, system_rng, "Raw");
      dec.decrypt(std::span<uint8_t>(K, 32), std::span<const uint8_t>(c, nc), 32);
      return R_OK;
   });
}

int lib_encaps(int p, const uint8_t* ek, size_t nek, const uint8_t* m, size_t nm, uint8_t* c, size_t* nc, uint8_t* K) {
   return guarded([&] {
      Botan::ML_KEM_PublicKey pk(std::span<const uint8_t>(ek, nek), mode(p));
      Botan::PK_KEM_Encryptor enc(pk, "Raw");
      Fixed_Randomness rng(std::span<const uint8_t>(m, nm));
      const size_t lc = enc.encapsulated_key_length();
      enc.encrypt(std::span<uint8_t>(c, lc), std::span<uint8_t>(K, 32), rng, 32);
      if(rng.remaining() != 0) randomness_mismatch++;
      *nc = lc;
      return R_OK;
   });
}

int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K) {
   return guarded([&] {
      Botan::ML_KEM_PrivateKey sk(std::span<const uint8_t>(dk, ndk), mode(p));
      Botan::PK_KEM_Decryptor dec(sk, system_rng, "Raw");
      dec.decrypt(std::span<uint8_t>(K, 32), std::span<const uint8_t>(c, nc), 32);
      return R_OK;
   });
}

void lib_end(int) {
   std::printf("  Botan exceptions (counted as rejections by the library), by vector type K/D/E/X and message:\n");
   for(const auto& [msg, n] : exceptions) {
      std::printf("    %5ld  %s\n", n, msg.c_str());
   }
   std::printf("  encapsulations in which Botan did not consume exactly the 32 bytes of m: %ld\n", randomness_mismatch);
}
