/* Harness that runs all the Wycheproof ML-KEM vectors (output of mlkem_full_to_text.py) through a library.
 * It is the usual three-file ML-KEM harness with two changes: it adds key generation from a seed (type K) and it
 * separates "the library rejects it" from "the adapter did not call the library".
 *
 * Each adapter defines these functions (p is 512, 768 or 1024). All of them return:
 *    1  the library performed the operation and reported success
 *    0  the library rejected it (error code, exception, null object)
 *   -1  the library has no public interface for it (not applicable; not counted)
 *   -2  the adapter did NOT call the library: the interface cannot take that input (for example, it takes
 *       fixed-size arrays and the vector has another length)
 *
 *   lib_keygen    generates the key pair from the seed d||z. Returns ek and dk if the library gives them (*nek, *ndk;
 *                 0 if not).
 *   lib_seed      generates the key pair from the seed and decapsulates c; returns the secret in K and, if it can, ek.
 *   lib_encaps    encapsulates with ek and the randomness m. If the library lets the caller fix m, it returns c
 *                 (*nc > 0) and K; if not, *nc = 0 and only acceptance or rejection is checked.
 *   lib_decaps_dk decapsulates c with the expanded private key dk.
 *   lib_end       called at the end of each parameter set, in case the adapter has something to report.
 *
 * Usage:  <program> <file from mlkem_full_to_text.py> <512|768|1024>
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#ifndef MLKEM_FULL_HARNESS_H
#define MLKEM_FULL_HARNESS_H

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define R_OK 1
#define R_REJECTED 0
#define R_NO_INTERFACE (-1)
#define R_NOT_CALLED (-2)

const char* lib_name(void);
void lib_init(int argc, char** argv);
int lib_keygen(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, uint8_t* dk, size_t* ndk);
int lib_seed(int p, const uint8_t* seed, size_t ns, uint8_t* ek, size_t* nek, const uint8_t* c, size_t nc,
             uint8_t* K);
int lib_encaps(int p, const uint8_t* ek, size_t nek, const uint8_t* m, size_t nm, uint8_t* c, size_t* nc, uint8_t* K);
int lib_decaps_dk(int p, const uint8_t* dk, size_t ndk, const uint8_t* c, size_t nc, uint8_t* K);
void lib_end(int p);

#define MK_EK(p) ((p) == 512 ? 800 : (p) == 768 ? 1184 : 1568)
#define MK_DK(p) ((p) == 512 ? 1632 : (p) == 768 ? 2400 : 3168)
#define MK_CT(p) ((p) == 512 ? 768 : (p) == 768 ? 1088 : 1568)

#define HARNESS_MAXB 8192
static size_t harness_hex(const char* s, uint8_t* out)
{
    size_t n = 0;
    while (s[0] && s[1] && n < HARNESS_MAXB) {
        int v = 0, i;
        for (i = 0; i < 2; i++) {
            char ch = s[i];
            v <<= 4;
            if (ch >= '0' && ch <= '9') v |= ch - '0';
            else if (ch >= 'a' && ch <= 'f') v |= ch - 'a' + 10;
            else if (ch >= 'A' && ch <= 'F') v |= ch - 'A' + 10;
            else return n;
        }
        out[n++] = (uint8_t)v;
        s += 2;
    }
    return n;
}

static int harness_equal(const uint8_t* a, size_t na, const uint8_t* b, size_t nb)
{
    return na == nb && memcmp(a, b, na) == 0;
}

#define NT 4
static const char* const HARNESS_TYPE[NT] = {"keygen", "seed+decaps", "encaps", "expanded dk"};
/* Type (K, D, E, X) and tcId of the current vector, in case the adapter wants to group its errors. */
static char harness_current_type = '?';
static const char* harness_current_tcid = "";

static void harness_note(char* list, size_t cap, const char* tcid)
{
    size_t l = strlen(list);
    if (l + strlen(tcid) + 2 < cap) { if (l) strcat(list, ","); strcat(list, tcid); }
}

int main(int argc, char** argv)
{
    static char line[100000];
    static uint8_t a[HARNESS_MAXB], b[HARNESS_MAXB], c[HARNESS_MAXB], d[HARNESS_MAXB], o1[HARNESS_MAXB], o2[HARNESS_MAXB];
    static char not_called[NT][8000], no_interface[NT][8000];
    FILE* f = argc > 2 ? fopen(argv[1], "r") : NULL;
    int p = argc > 2 ? atoi(argv[2]) : 0;
    long n[NT] = {0}, nv[NT] = {0}, ni[NT] = {0}, vok[NT] = {0}, vbad[NT] = {0}, irlib[NT] = {0}, irad[NT] = {0};
    long iacc[NT] = {0}, na[NT] = {0}, cmp_ek[NT] = {0}, cmp_dk[NT] = {0}, cmp_ct[NT] = {0}, discrep = 0;
    int t;

    if (f == NULL) { printf("usage: program <vectors> <512|768|1024>\n"); return 2; }
    lib_init(argc, argv);
    printf("-- %s  ML-KEM-%d\n", lib_name(), p);
    while (fgets(line, sizeof(line), f)) {
        char* x[8];
        char* q = line;
        uint8_t K[64];
        int i, r, valid, good = 0;
        size_t la, lb, lc, ld, n1 = 0, n2 = 0;
        line[strcspn(line, "\r\n")] = 0;
        for (i = 0; i < 8; i++) {
            x[i] = q;
            if (i < 7) { q = strchr(q, '|'); if (q == NULL) break; *q++ = 0; }
        }
        if (i < 7) continue;
        valid = strcmp(x[2], "valid") == 0;
        if (!valid && strcmp(x[2], "invalid") != 0) { printf("  unknown result \"%s\" tcId=%s\n", x[2], x[1]); continue; }
        memset(K, 0, sizeof(K));
        la = harness_hex(x[3], a); lb = harness_hex(x[4], b); lc = harness_hex(x[5], c); ld = harness_hex(x[6], d);
        harness_current_type = x[0][0];
        harness_current_tcid = x[1];
        switch (x[0][0]) {
        case 'K':  /* a = seed, b = ek, c = dk */
            t = 0;
            r = lib_keygen(p, a, la, o1, &n1, o2, &n2);
            if (r == 1) { cmp_ek[t] += n1 > 0; cmp_dk[t] += n2 > 0; }
            good = r == 1 && (n1 > 0 || n2 > 0) && (n1 == 0 || harness_equal(o1, n1, b, lb)) &&
                   (n2 == 0 || harness_equal(o2, n2, c, lc));
            break;
        case 'D':  /* a = seed, b = ek, c = ciphertext, d = secret */
            t = 1;
            r = lib_seed(p, a, la, o1, &n1, c, lc, K);
            if (r == 1 && n1 > 0 && lb > 0) cmp_ek[t]++;
            good = r == 1 && ld == 32 && memcmp(K, d, 32) == 0 && (n1 == 0 || lb == 0 || harness_equal(o1, n1, b, lb));
            break;
        case 'E':  /* a = m, b = ek, c = ciphertext, d = secret */
            t = 2;
            r = lib_encaps(p, b, lb, a, la, o2, &n1, K);
            if (r == 1 && n1 > 0) cmp_ct[t]++;
            good = r == 1 && (n1 == 0 || (harness_equal(o2, n1, c, lc) && ld == 32 && memcmp(K, d, 32) == 0));
            break;
        case 'X':  /* a = dk, b = ciphertext, c = secret */
            t = 3;
            r = lib_decaps_dk(p, a, la, b, lb, K);
            good = r == 1 && lc == 32 && memcmp(K, c, 32) == 0;
            break;
        default:
            continue;
        }
        if (r == R_NO_INTERFACE) { na[t]++; harness_note(no_interface[t], sizeof(no_interface[t]), x[1]); continue; }
        n[t]++;
        if (valid) {
            nv[t]++;
            if (good) vok[t]++;
            else {
                vbad[t]++; discrep++;
                printf("  DISCREPANCY valid fails       [%s] tcId=%s (%s)  %s\n", HARNESS_TYPE[t], x[1],
                       r == 1 ? "the library gives another result" : r == 0 ? "the library rejects it"
                                                                         : "the adapter did not call the library", x[7]);
            }
        } else {
            ni[t]++;
            if (r == 1) {
                iacc[t]++; discrep++;
                printf("  DISCREPANCY INVALID ACCEPTED  [%s] tcId=%s  %s\n", HARNESS_TYPE[t], x[1], x[7]);
            } else if (r == 0) irlib[t]++;
            else { irad[t]++; harness_note(not_called[t], sizeof(not_called[t]), x[1]); }
        }
    }
    printf("  %-15s %8s %8s %8s %8s %8s %12s %12s %9s %12s\n", "file", "vectors", "valid", "ok", "fail",
           "invalid", "rej.lib", "rej.adapt", "ACCEPTED", "no_interface");
    for (t = 0; t < NT; t++)
        printf("  %-15s %8ld %8ld %8ld %8ld %8ld %12ld %12ld %9ld %12ld\n", HARNESS_TYPE[t], n[t], nv[t], vok[t],
               vbad[t], ni[t], irlib[t], irad[t], iacc[t], na[t]);
    for (t = 0; t < NT; t++) {
        if (not_called[t][0]) printf("  [%s] invalid vectors the adapter did not pass to the library, tcId: %s\n", HARNESS_TYPE[t], not_called[t]);
        if (no_interface[t][0]) printf("  [%s] no interface in the library, tcId: %s\n", HARNESS_TYPE[t], no_interface[t]);
    }
    printf("  compared: keygen ek %ld and dk %ld; seed+decaps ek %ld; encaps ciphertext and secret %ld\n",
           cmp_ek[0], cmp_dk[0], cmp_ek[1], cmp_ct[2]);
    lib_end(p);
    printf("SUMMARY %s ML-KEM-%d: %ld vectors run, %ld without interface, DISCREPANCIES=%ld\n", lib_name(), p,
           n[0] + n[1] + n[2] + n[3], na[0] + na[1] + na[2] + na[3], discrep);
    return 0;
}

#endif
