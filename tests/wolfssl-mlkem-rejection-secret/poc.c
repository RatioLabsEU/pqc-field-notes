/* wolfSSL ML-KEM: is the implicit-rejection secret independent of the private value z?
 *
 * Two key pairs are generated from seeds d||z1 and d||z2 (same d, different z), so they share the same
 * encapsulation key. The same invalid ciphertext is decapsulated with both. FIPS 203 requires the result to be
 * J(z||c) = SHAKE256(z||c, 32), which must differ between the two keys.
 *
 * Output, one line per parameter set:  set|z1|z2|c|K1|K2      (hex)   -> pipe into check.py
 */
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/settings.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <stdio.h>
#include <string.h>

static void hex(const unsigned char* b, size_t n) { size_t i; for (i = 0; i < n; i++) printf("%02x", b[i]); }

static int decap(int type, const unsigned char* seed, const unsigned char* c, word32 clen, unsigned char* K)
{
    static unsigned char ek[2000];
    MlKemKey k;
    word32 eklen = 0;
    int ret = wc_MlKemKey_Init(&k, type, NULL, INVALID_DEVID);
    if (ret != 0) return ret;
    ret = wc_MlKemKey_MakeKeyWithRandom(&k, seed, 64);              /* seed = d || z */
    if (ret == 0) ret = wc_MlKemKey_PublicKeySize(&k, &eklen);
    if (ret == 0) ret = wc_MlKemKey_EncodePublicKey(&k, ek, eklen);
    if (ret == 0) ret = wc_MlKemKey_Decapsulate(&k, K, c, clen);
    wc_MlKemKey_Free(&k);
    return ret;
}

int main(void)
{
    static const int SET[3] = { 512, 768, 1024 };
    static const word32 CLEN[3] = { 768, 1088, 1568 };
    int j;
    for (j = 0; j < 3; j++) {
        int type = SET[j] == 512 ? WC_ML_KEM_512 : SET[j] == 768 ? WC_ML_KEM_768 : WC_ML_KEM_1024;
        unsigned char s1[64], s2[64], c[1568], K1[32], K2[32];
        word32 i;
        for (i = 0; i < 64; i++) s1[i] = (unsigned char)(i * 7 + 1);
        memcpy(s2, s1, 64);
        for (i = 32; i < 64; i++) s2[i] ^= 0xFF;                    /* same d, different z */
        for (i = 0; i < CLEN[j]; i++) c[i] = (unsigned char)(i * 13 + 5);   /* not a valid ciphertext */
        if (decap(type, s1, c, CLEN[j], K1) != 0 || decap(type, s2, c, CLEN[j], K2) != 0) {
            printf("%d|error\n", SET[j]);
            continue;
        }
        printf("%d|", SET[j]); hex(s1 + 32, 32); printf("|"); hex(s2 + 32, 32); printf("|"); hex(c, CLEN[j]);
        printf("|"); hex(K1, 32); printf("|"); hex(K2, 32); printf("\n");
    }
    return 0;
}
