/* Generates our OWN edge cases (ours, not NIST's) for one SLH-DSA parameter set, in the same text format as
 * acvp_to_text.py. It is built with the sphincsplus reference code (branch bas/fips205, ref/) for one parameter set
 * (-DPARAMS=...) and signs deterministically (addrnd = NULL, that is, PK.seed).
 *
 * Usage:  own_cases <set> <sk hex> <pk hex>        (the key is the one of the first ACVP keyGen vector of the set)
 *
 * Cases (all pure SLH-DSA, external interface; the comment starts with "OWN"):
 *   P1  255-byte context (0x00..0xFE): valid sg and valid sv.
 *   P2  256-byte context (0x00..0xFF): an sg that the library must REFUSE to sign (FIPS 205, algorithm 22, lines 1-3:
 *       "if |ctx| > 255 then return error"); and an sv that it must reject, in two variants:
 *       P2a  the signature is made with the internal interface over M' = 0x00 || 0x00 || ctx(256) || M, which is what
 *            an implementation that stores |ctx| in one byte without checking it would verify (256 -> 0);
 *       P2b  the signature of P1 (255-byte context, the same first 255 bytes), which is what an implementation that
 *            cuts the context to 255 bytes would accept.
 *   P3  empty message with a 3-byte context: valid sg and sv.
 *   P4  non-empty message with an empty context: valid sg and sv.
 *   P5  empty message and empty context: valid sg and sv.
 *   P6  signature of P4 one byte short: invalid sv.
 *   P7  signature of P4 one byte long (0x00 at the end): invalid sv.
 *   P8  public key one byte short (signature of P4): invalid sv.
 *   P9  public key one byte long (0x00 at the end; signature of P4): invalid sv.
 * Every signature generated is first checked with crypto_sign_verify of the reference code itself.
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"
#include "params.h"

static uint8_t sk[SPX_SK_BYTES], pk[SPX_PK_BYTES];
static const char* pset;

static void hex(const uint8_t* b, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++) printf("%02X", b[i]);
}
static void read_hex(const char* s, uint8_t* b, size_t n)
{
    size_t i;
    unsigned v;
    if (strlen(s) != 2 * n) { fprintf(stderr, "key of unexpected length\n"); exit(2); }
    for (i = 0; i < n; i++) { sscanf(s + 2 * i, "%2x", &v); b[i] = (uint8_t)v; }
}

/* kind|tcId|set|interface|prehash|det|hashAlg|expected|sk|pk|seed|addrnd|msg|ctx|ph|sig|comment */
static void emit(const char* kind, const char* id, const char* expected, const uint8_t* p, size_t np, const uint8_t* m,
                 size_t nm, const uint8_t* c, size_t nc, const uint8_t* s, size_t ns, const char* comment)
{
    printf("%s|%s|%s|external|pure|%s|none|%s|", kind, id, pset, strcmp(kind, "sg") == 0 ? "1" : "-", expected);
    hex(sk, sizeof(sk)); printf("|");
    hex(p, np); printf("|||");
    hex(m, nm); printf("|");
    hex(c, nc); printf("||");
    hex(s, ns); printf("|OWN %s\n", comment);
}

static size_t sign_ref(uint8_t* s, const uint8_t* m, size_t nm, const uint8_t* c, size_t nc)
{
    size_t ns = 0;
    if (crypto_sign_signature_derand(s, &ns, m, nm, c, nc, sk, NULL) != 0 || ns != SPX_BYTES
        || crypto_sign_verify(s, ns, m, nm, c, nc, pk) != 0) {
        fprintf(stderr, "the reference code does not sign or does not verify\n");
        exit(2);
    }
    return ns;
}

int main(int argc, char** argv)
{
    static uint8_t s1[SPX_BYTES + 1], s2[SPX_BYTES], s3[SPX_BYTES], s4[SPX_BYTES + 1], s5[SPX_BYTES], pre[258],
        pkl[SPX_PK_BYTES + 1];
    /* The message text of our run was different (another short ASCII string); the cases do not depend on it. */
    static const uint8_t msg[] = "own edge case";
    static const uint8_t c3[] = {0x61, 0x62, 0x63};
    uint8_t ctx[256];
    size_t nm = sizeof(msg) - 1, ns, i;

    if (argc != 4) { fprintf(stderr, "usage: own_cases <set> <sk hex> <pk hex>\n"); return 2; }
    pset = argv[1];
    read_hex(argv[2], sk, sizeof(sk));
    read_hex(argv[3], pk, sizeof(pk));
    if (memcmp(sk + 2 * SPX_N, pk, SPX_PK_BYTES) != 0) { fprintf(stderr, "sk and pk do not match\n"); return 2; }
    for (i = 0; i < 256; i++) ctx[i] = (uint8_t)i;

    /* P1: 255-byte context */
    ns = sign_ref(s1, msg, nm, ctx, 255);
    emit("sg", "P1", "valid", pk, sizeof(pk), msg, nm, ctx, 255, s1, ns, "255-byte context");
    emit("sv", "P1", "valid", pk, sizeof(pk), msg, nm, ctx, 255, s1, ns, "255-byte context");
    /* P2: 256-byte context; the reference code has to refuse */
    if (crypto_sign_signature_derand(s2, &ns, msg, nm, ctx, 256, sk, NULL) == 0) {
        fprintf(stderr, "the reference code signs with a 256-byte context\n");
        return 2;
    }
    emit("sg", "P2", "invalid", pk, sizeof(pk), msg, nm, ctx, 256, NULL, 0, "256-byte context (must refuse to sign)");
    pre[0] = 0x00; pre[1] = 0x00; memcpy(pre + 2, ctx, 256);
    if (crypto_sign_signature_internal(s2, &ns, msg, nm, pre, 258, sk, NULL) != 0) return 2;
    emit("sv", "P2a", "invalid", pk, sizeof(pk), msg, nm, ctx, 256, s2, ns,
         "256-byte context, signature over 00||00||ctx||M (length truncated to one byte)");
    emit("sv", "P2b", "invalid", pk, sizeof(pk), msg, nm, ctx, 256, s1, SPX_BYTES,
         "256-byte context, signature of the context cut to 255 bytes");
    /* P3: empty message, 3-byte context */
    ns = sign_ref(s3, msg, 0, c3, 3);
    emit("sg", "P3", "valid", pk, sizeof(pk), msg, 0, c3, 3, s3, ns, "empty message");
    emit("sv", "P3", "valid", pk, sizeof(pk), msg, 0, c3, 3, s3, ns, "empty message");
    /* P4: empty context */
    ns = sign_ref(s4, msg, nm, ctx, 0);
    emit("sg", "P4", "valid", pk, sizeof(pk), msg, nm, ctx, 0, s4, ns, "empty context");
    emit("sv", "P4", "valid", pk, sizeof(pk), msg, nm, ctx, 0, s4, ns, "empty context");
    /* P5: empty message and empty context */
    ns = sign_ref(s5, msg, 0, ctx, 0);
    emit("sg", "P5", "valid", pk, sizeof(pk), msg, 0, ctx, 0, s5, ns, "empty message and empty context");
    emit("sv", "P5", "valid", pk, sizeof(pk), msg, 0, ctx, 0, s5, ns, "empty message and empty context");
    /* P6, P7: signature of P4 one byte short and one byte long */
    emit("sv", "P6", "invalid", pk, sizeof(pk), msg, nm, ctx, 0, s4, SPX_BYTES - 1, "signature one byte short");
    s4[SPX_BYTES] = 0x00;
    emit("sv", "P7", "invalid", pk, sizeof(pk), msg, nm, ctx, 0, s4, SPX_BYTES + 1, "signature one byte long");
    /* P8, P9: public key one byte short and one byte long */
    emit("sv", "P8", "invalid", pk, sizeof(pk) - 1, msg, nm, ctx, 0, s4, SPX_BYTES, "public key one byte short");
    memcpy(pkl, pk, sizeof(pk)); pkl[sizeof(pk)] = 0x00;
    emit("sv", "P9", "invalid", pkl, sizeof(pk) + 1, msg, nm, ctx, 0, s4, SPX_BYTES, "public key one byte long");
    return 0;
}
