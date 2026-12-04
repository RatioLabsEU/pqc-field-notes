# Botan: Wycheproof ML-KEM vectors

`botan_adapter.cpp` runs all the Wycheproof ML-KEM files through Botan. It uses only the public interface:

- `ML_KEM_PublicKey` and `ML_KEM_PrivateKey`, from `ml_kem.h`: they are aliases of `Kyber_PublicKey` and `Kyber_PrivateKey`.
- `PK_KEM_Encryptor` and `PK_KEM_Decryptor`, from `pubkey.h`, with KDF `Raw`.

Build and run (gcc 13 or later, C++20, git and python3; a clone of [C2SP/wycheproof](https://github.com/C2SP/wycheproof) at `65ca494727a5`):

```
bash run.sh /tmp/code-reading <wycheproof clone> > botan.log
```

Two builds of commit `3a5a820fa54e` (19 November 2026) are used. It is later than the 3.14.1 tag (6 November 2026), and its `version.txt` still says 3.14.1.

- **portable**: the directory in `$BOTAN_PORTABLE` (default `~/pqc-build/botan-master`). The script does not build it; it has to exist beforehand, configured with `--minimized-build --enable-modules=ml_kem,kyber,system_rng --disable-shared-library --without-documentation --build-targets=static`, with `configure.py`'s output kept in `_configure.log`. It does not include `kyber_avx2`. For example:

  ```
  git init -q botan-master && cd botan-master
  git remote add origin https://github.com/randombit/botan.git
  git fetch -q --depth 1 origin 3a5a820fa54e259bb5f7656cbe9604fad8fa4bbd && git checkout -q FETCH_HEAD
  python3 configure.py --minimized-build --enable-modules=ml_kem,kyber,system_rng --disable-shared-library \
      --without-documentation --build-targets=static > _configure.log 2>&1 && make -j"$(nproc)"
  ```

- **avx2**: a fresh clone without history in `<work>/botan`, static build with the default options and all modules. `kyber_avx2` is an internal module and `configure.py` does not let you request it in a minimized build. It runs twice:
  - as is: the CPU has AVX2;
  - with `BOTAN_CLEAR_CPUID=avx2`, which forces the portable path.
  - At the end, if `gdb` is present, a breakpoint is set at `Botan::Kyber_AVX2::ntt` with and without that variable. This shows whether the AVX2 code really runs.

How the adapter handles each case:

- **Seed.** It is passed to `ML_KEM_PrivateKey(bytes, mode)` with the vector's length. If the length is not valid, Botan decides.
- **Encapsulation.** The randomness `m` is fixed with our own subclass of `RandomNumberGenerator`, which is public. This way the ciphertext and the secret are compared too.
- **Inputs.** The adapter discards none: any Botan exception counts as a rejection by the library. At the end of each parameter set the exceptions are listed by vector type and message.

To build only the adapter:

```
g++ -O2 -std=c++20 -DBOTAN_COMMIT='"3a5a820fa54e"' -I<botan>/build/include/public -I../common botan_adapter.cpp <botan>/libbotan-3.a -lpthread -o botan_adapter
./botan_adapter mlkem_768.txt 768
```

Copyright 2026 [RatioLabs](https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
