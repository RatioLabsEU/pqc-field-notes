// BoringSSL adapter for seeds.h: MLKEM768_private_key_from_seed and MLKEM1024_private_key_from_seed take the length.
// BoringSSL has no ML-KEM-512.
//
// Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
#include <openssl/mlkem.h>
extern "C" {
#include "seeds.h"
}

const char* lib_name(void) { return "BoringSSL"; }
void lib_init(void) {}
int lib_keygen(int p, const uint8_t* seed, size_t n) {
  static MLKEM768_private_key k768;
  static MLKEM1024_private_key k1024;
  if (p == 512) return -1;
  return p == 768 ? MLKEM768_private_key_from_seed(&k768, seed, n) : MLKEM1024_private_key_from_seed(&k1024, seed, n);
}
