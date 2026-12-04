/* NSS adapter through the public PKCS#11 interface (pk11pub.h) for common/mlkem_full_harness.h.
 *
 * - Private key from a seed or expanded: PK11_ImportDERPrivateKeyInfoAndReturnKey with a PrivateKeyInfo (PKCS#8)
 *   that the adapter builds around the vector's bytes, following RFC 9935: OID id-alg-ml-kem-NNN without parameters
 *   and, as privateKey, the "seed" alternative ([0] IMPLICIT OCTET STRING, tag 0x80) or "expandedKey"
 *   (OCTET STRING, 0x04). The wrapper carries the real length of the vector's bytes: NSS decides.
 * - Decapsulation: PK11_Decapsulate; the secret is read with PK11_ExtractKeyValue + PK11_GetKeyData.
 * - Encapsulation: SECKEYPublicKey (kyberKey) with the vector's key, PK11_Encapsulate (which imports it into the token).
 *   PK11 does not let the caller fix the randomness m: for valid vectors it only checks that NSS accepts the key and
 *   returns a ciphertext of the right length and a 32-byte secret; for invalid ones, that it rejects it.
 * - keygen: ek with SECKEY_ConvertToPublicKey and dk with PK11_ReadRawAttribute(CKA_VALUE), if NSS gives them.
 * The adapter discards no input.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <nss.h>
#include <pk11pub.h>
#include <keyhi.h>
#include <certt.h>
#include <secerr.h>
#include <prerror.h>
#include "mlkem_full_harness.h"

static PK11SlotInfo* slot;

/* Rejections grouped by vector type, stage at which NSS returns the error, and error code. */
static struct { char type; const char* stage; int code; long n; } errors[64];
static int nerr;
static void record_error(const char* stage)
{
    int e = PORT_GetError(), i;
    for (i = 0; i < nerr; i++)
        if (errors[i].type == harness_current_type && errors[i].stage == stage && errors[i].code == e) { errors[i].n++; return; }
    if (nerr < 64) { errors[nerr].type = harness_current_type; errors[nerr].stage = stage; errors[nerr].code = e; errors[nerr++].n = 1; }
}
static const char* error_name(int e)
{
    switch (e) {
    case 0: return "(no code)";
    case SEC_ERROR_INVALID_ARGS: return "SEC_ERROR_INVALID_ARGS";
    case SEC_ERROR_BAD_DATA: return "SEC_ERROR_BAD_DATA";
    case SEC_ERROR_BAD_KEY: return "SEC_ERROR_BAD_KEY";
    case SEC_ERROR_BAD_DER: return "SEC_ERROR_BAD_DER";
    case SEC_ERROR_INVALID_KEY: return "SEC_ERROR_INVALID_KEY";
    case SEC_ERROR_LIBRARY_FAILURE: return "SEC_ERROR_LIBRARY_FAILURE";
    case SEC_ERROR_PKCS11_GENERAL_ERROR: return "SEC_ERROR_PKCS11_GENERAL_ERROR";
    default: return PR_ErrorToName(e) ? PR_ErrorToName(e) : "?";
    }
}

static KyberParams kp(int p) { return p == 512 ? params_ml_kem512 : p == 768 ? params_ml_kem768 : params_ml_kem1024; }

static size_t put_len(uint8_t* o, size_t n)
{
    if (n < 0x80) { o[0] = (uint8_t)n; return 1; }
    if (n < 0x100) { o[0] = 0x81; o[1] = (uint8_t)n; return 2; }
    o[0] = 0x82; o[1] = (uint8_t)(n >> 8); o[2] = (uint8_t)n; return 3;
}

/* PrivateKeyInfo ::= SEQUENCE { INTEGER 0, SEQUENCE { OID }, OCTET STRING { privateKey } } */
static size_t build_pkcs8(int p, uint8_t tag, const uint8_t* b, size_t nb, uint8_t* out)
{
    static uint8_t pk[8192], body[8192];
    static const uint8_t oid[] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x04, 0x00};
    size_t n = 0, m = 0, k = 0;
    pk[n++] = tag; n += put_len(pk + n, nb); memcpy(pk + n, b, nb); n += nb;
    body[m++] = 0x02; body[m++] = 0x01; body[m++] = 0x00;
    body[m++] = 0x30; body[m++] = sizeof(oid);
    memcpy(body + m, oid, sizeof(oid)); body[m + sizeof(oid) - 1] = p == 512 ? 1 : p == 768 ? 2 : 3; m += sizeof(oid);
    body[m++] = 0x04; m += put_len(body + m, n); memcpy(body + m, pk, n); m += n;
    out[k++] = 0x30; k += put_len(out + k, m); memcpy(out + k, body, m); k += m;
    return k;
}

static SECKEYPrivateKey* import_key(int p, uint8_t tag, const uint8_t* b, size_t nb)
{
    static uint8_t der[9000];
    SECItem item;
    SECKEYPrivateKey* sk = NULL;
    item.type = siBuffer; item.data = der; item.len = (unsigned)build_pkcs8(p, tag, b, nb, der);
    PORT_SetError(0);
    if (PK11_ImportDERPrivateKeyInfoAndReturnKey(slot, &item, NULL, NULL, PR_FALSE, PR_FALSE, KU_ALL, &sk, NULL) != SECSuccess) {
        record_error(tag == 0x80 ? "import PKCS#8 (seed)" : "import PKCS#8 (expandedKey)");
        return NULL;
    }
    return sk;
}

static int decapsulate(SECKEYPrivateKey* sk, const uint8_t* c, size_t nc, uint8_t* K)
{
    SECItem ct;
    PK11SymKey* ss = NULL;
    SECItem* v;
    int r = R_REJECTED;
    ct.type = siBuffer; ct.data = (unsigned char*)c; ct.len = (unsigned)nc;
    PORT_SetError(0);
    if (PK11_Decapsulate(sk, &ct, CKM_HKDF_DERIVE, PK11_ATTR_SESSION | PK11_ATTR_INSENSITIVE | PK11_ATTR_PUBLIC,
                         CKF_DERIVE, &ss) != SECSuccess) {
        record_error("PK11_Decapsulate");
        return R_REJECTED;
    }
    if (PK11_ExtractKeyValue(ss) == SECSuccess && (v = PK11_GetKeyData(ss)) != NULL && v->len == 32) {
        memcpy(K, v->data, 32);
        r = R_OK;
    } else {
        printf("  (warning: NSS decapsulates but a 32-byte secret could not be read)\n");
    }
    PK11_FreeSymKey(ss);
    return r;
}

const char* lib_name(void) { static char n[64]; snprintf(n, sizeof(n), "NSS %s PK11 %s", NSS_GetVersion(), NSS_COMMIT); return n; }

void lib_init(int argc, char** argv)
{
    (void)argc; (void)argv;
    if (NSS_NoDB_Init(NULL) != SECSuccess) { printf("NSS_NoDB_Init fails: %d\n", PORT_GetError()); exit(2); }
    slot = PK11_GetInternalSlot();
    if (slot == NULL) { printf("no internal slot\n"); exit(2); }
    {   /* which softoken and which freebl NSS actually loaded */
        char l[600];
        FILE* f = fopen("/proc/self/maps", "r");
        while (f && fgets(l, sizeof(l), f))
            if ((strstr(l, "softokn3") || strstr(l, "freeblpriv3") || strstr(l, "libnss3")) && strstr(l, "r-xp"))
                printf("  loaded: %s", strchr(l, '/') ? strchr(l, '/') : l);
        if (f) fclose(f);
    }
}

int lib_keygen(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, uint8_t* dk, size_t* ndk)
{
    SECKEYPrivateKey* sk = import_key(p, 0x80, seed, ns);
    SECKEYPublicKey* pub;
    SECItem v;
    if (sk == NULL) return R_REJECTED;
    pub = SECKEY_ConvertToPublicKey(sk);
    if (pub != NULL) {
        memcpy(ek, pub->u.kyber.publicValue.data, pub->u.kyber.publicValue.len);
        *nek = pub->u.kyber.publicValue.len;
        SECKEY_DestroyPublicKey(pub);
    }
    if (PK11_ReadRawAttribute(PK11_TypePrivKey, sk, CKA_VALUE, &v) == SECSuccess) {
        memcpy(dk, v.data, v.len);
        *ndk = v.len;
        SECITEM_FreeItem(&v, PR_FALSE);
    }
    SECKEY_DestroyPrivateKey(sk);
    return R_OK;
}

int lib_seed(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, const uint8_t* c, size_t nc,
             uint8_t* K)
{
    SECKEYPrivateKey* sk = import_key(p, 0x80, seed, ns);
    SECKEYPublicKey* pub;
    int r;
    if (sk == NULL) return R_REJECTED;
    pub = SECKEY_ConvertToPublicKey(sk);
    if (pub != NULL) {
        memcpy(ek, pub->u.kyber.publicValue.data, pub->u.kyber.publicValue.len);
        *nek = pub->u.kyber.publicValue.len;
        SECKEY_DestroyPublicKey(pub);
    }
    r = decapsulate(sk, c, nc, K);
    SECKEY_DestroyPrivateKey(sk);
    return r;
}

int lib_encaps(int p, const uint8_t* ek, size_t nek, const uint8_t* m, size_t nm, uint8_t* c, size_t* nc, uint8_t* K)
{
    PLArenaPool* arena = PORT_NewArena(2048);
    SECKEYPublicKey* pub = PORT_ArenaZNew(arena, SECKEYPublicKey);
    PK11SymKey* ss = NULL;
    SECItem* ct = NULL;
    SECItem* v;
    int r = R_REJECTED;
    (void)m; (void)nm; (void)c;
    pub->arena = arena;
    pub->keyType = kyberKey;
    pub->pkcs11Slot = NULL;
    pub->pkcs11ID = CK_INVALID_HANDLE;
    pub->u.kyber.params = kp(p);
    pub->u.kyber.publicValue.type = siBuffer;
    pub->u.kyber.publicValue.data = PORT_ArenaAlloc(arena, nek);
    memcpy(pub->u.kyber.publicValue.data, ek, nek);
    pub->u.kyber.publicValue.len = (unsigned)nek;
    PORT_SetError(0);
    if (PK11_Encapsulate(pub, CKM_HKDF_DERIVE, PK11_ATTR_SESSION | PK11_ATTR_INSENSITIVE | PK11_ATTR_PUBLIC, CKF_DERIVE,
                         &ss, &ct) != SECSuccess) {
        record_error(pub->pkcs11Slot == NULL ? "PK11_Encapsulate (importing ek)" : "PK11_Encapsulate (ek already imported)");
    } else {
        r = R_OK; /* NSS accepted the key: if the vector is invalid, it counts as accepted */
        if (ct->len == (unsigned)MK_CT(p) && PK11_ExtractKeyValue(ss) == SECSuccess && (v = PK11_GetKeyData(ss)) != NULL &&
            v->len == 32) {
            memcpy(K, v->data, 32);
            *nc = 0; /* randomness not fixed: c and K are not compared */
        } else {
            /* returning what NSS gave makes a valid vector come out as "another result" */
            printf("  (warning: NSS encapsulates but the ciphertext is %u bytes long or the secret could not be read)\n", ct->len);
            memcpy(c, ct->data, ct->len);
            *nc = ct->len ? ct->len : 1;
        }
        PK11_FreeSymKey(ss);
        SECITEM_FreeItem(ct, PR_TRUE);
    }
    SECKEY_DestroyPublicKey(pub); /* also frees the arena and the object imported into the token */
    return r;
}

int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K)
{
    SECKEYPrivateKey* sk = import_key(p, 0x04, dk, ndk);
    int r;
    if (sk == NULL) return R_REJECTED;
    r = decapsulate(sk, c, nc, K);
    SECKEY_DestroyPrivateKey(sk);
    return r;
}

void lib_end(int p)
{
    int i;
    (void)p;
    printf("  NSS rejections (vector type K/D/E/X | stage | error code):\n");
    for (i = 0; i < nerr; i++)
        printf("    %5ld  %c | %s | %d %s\n", errors[i].n, errors[i].type, errors[i].stage, errors[i].code,
               error_name(errors[i].code));
}
