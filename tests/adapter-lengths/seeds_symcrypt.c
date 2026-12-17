/* SymCrypt adapter for seeds.h: SymCryptMlKemkeySetValue takes the length.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <sys/random.h>
#include "symcrypt.h"
#include "seeds.h"

SYMCRYPT_ENVIRONMENT_POSIX_USERMODE

PVOID SYMCRYPT_CALL SymCryptCallbackAlloc(SIZE_T n)
{
    void* p = NULL;
    return posix_memalign(&p, SYMCRYPT_ASYM_ALIGN_VALUE, n) == 0 ? p : NULL;
}
VOID SYMCRYPT_CALL SymCryptCallbackFree(PVOID p) { free(p); }
SYMCRYPT_ERROR SYMCRYPT_CALL SymCryptCallbackRandom(PBYTE b, SIZE_T n)
{
    return getrandom(b, n, 0) == (ssize_t)n ? SYMCRYPT_NO_ERROR : SYMCRYPT_EXTERNAL_FAILURE;
}
PVOID SYMCRYPT_CALL SymCryptCallbackAllocateMutexFastInproc(void) { return malloc(1); }
VOID SYMCRYPT_CALL SymCryptCallbackFreeMutexFastInproc(PVOID p) { free(p); }
VOID SYMCRYPT_CALL SymCryptCallbackAcquireMutexFastInproc(PVOID p) { (void)p; }
VOID SYMCRYPT_CALL SymCryptCallbackReleaseMutexFastInproc(PVOID p) { (void)p; }

const char* lib_name(void) { return "SymCrypt"; }
void lib_init(void) { SymCryptInit(); }
int lib_keygen(int p, const uint8_t* seed, size_t n)
{
    PSYMCRYPT_MLKEMKEY k = SymCryptMlKemkeyAllocate(p == 512 ? SYMCRYPT_MLKEM_PARAMS_MLKEM512
                                                  : p == 768 ? SYMCRYPT_MLKEM_PARAMS_MLKEM768 : SYMCRYPT_MLKEM_PARAMS_MLKEM1024);
    int ok;
    if (k == NULL) return 0;
    ok = SymCryptMlKemkeySetValue(seed, n, SYMCRYPT_MLKEMKEY_FORMAT_PRIVATE_SEED, 0, k) == SYMCRYPT_NO_ERROR;
    SymCryptMlKemkeyFree(k);
    return ok;
}
