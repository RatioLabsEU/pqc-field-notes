/* Harness that runs the Wycheproof ML-DSA VERIFICATION vectors (mldsa_NN_verify_test.json, commit 65ca494727a5)
 * through a library written in C.
 *
 * It is the usual ML-DSA verification harness with the return convention of mlkem_full_harness.h, to separate
 * "the library rejects it" from "the adapter did not call the library". The adapter defines:
 *
 *   const char* lib_name(void);
 *   void lib_init(int argc, char** argv);
 *   int  lib_verify(int p, pk, npk, msg, nmsg, ctx, nctx, sig, nsig);      p = 44, 65 or 87
 *
 * and lib_verify returns:
 *    1  the library verified and said the signature is good
 *    0  the library said no (bad signature, key or context rejected, error code)
 *   -1  the library has no public interface for it (not counted)
 *   -2  the adapter did NOT call the library: the interface cannot take that input (fixed-size array and the vector
 *       has another length, or the context length is passed in one byte and the vector has 256 bytes)
 *
 * Input: the text of mldsa_verify_to_text.py, one line per vector:  tcId|result|pk|msg|ctx|sig|comment
 * Usage:  <program> <vectors> <44|65|87>
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#ifndef MLDSA_VERIFY_HARNESS_H
#define MLDSA_VERIFY_HARNESS_H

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
int lib_verify(int p, const uint8_t* pk, size_t npk, const uint8_t* msg, size_t nmsg, const uint8_t* ctx,
               size_t nctx, const uint8_t* sig, size_t nsig);

#define NV_MAXB 70000
static size_t nv_hex(const char* s, uint8_t* out)
{
    size_t n = 0;
    while (s[0] && s[1] && n < NV_MAXB) {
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

static void nv_note(char* list, size_t cap, const char* tcid)
{
    size_t l = strlen(list);
    if (l + strlen(tcid) + 2 < cap) { if (l) strcat(list, ","); strcat(list, tcid); }
}

int main(int argc, char** argv)
{
    static char line[400000];
    static uint8_t pk[NV_MAXB], msg[NV_MAXB], ctx[NV_MAXB], sig[NV_MAXB];
    static char not_called[8000], no_interface[8000];
    FILE* f = argc > 2 ? fopen(argv[1], "r") : NULL;
    int p = argc > 2 ? atoi(argv[2]) : 0;
    long n = 0, nv = 0, ni = 0, vok = 0, vbad = 0, irlib = 0, irad = 0, iacc = 0, na = 0;

    if (f == NULL || (p != 44 && p != 65 && p != 87)) { printf("usage: program <vectors> <44|65|87>\n"); return 2; }
    lib_init(argc, argv);
    printf("-- %s  ML-DSA-%d (verification)\n", lib_name(), p);
    while (fgets(line, sizeof(line), f)) {
        char* c[7];
        char* q = line;
        int i, r, valid;
        size_t npk, nmsg, nctx, nsig;
        line[strcspn(line, "\r\n")] = 0;
        for (i = 0; i < 7; i++) {
            c[i] = q;
            if (i < 6) { q = strchr(q, '|'); if (q == NULL) break; *q++ = 0; }
        }
        if (i < 6) continue;
        valid = strcmp(c[1], "valid") == 0;
        if (!valid && strcmp(c[1], "invalid") != 0) { printf("  unknown result \"%s\" tcId=%s\n", c[1], c[0]); continue; }
        npk = nv_hex(c[2], pk); nmsg = nv_hex(c[3], msg); nctx = nv_hex(c[4], ctx); nsig = nv_hex(c[5], sig);
        r = lib_verify(p, pk, npk, msg, nmsg, ctx, nctx, sig, nsig);
        if (r == R_NO_INTERFACE) { na++; nv_note(no_interface, sizeof(no_interface), c[0]); continue; }
        n++;
        if (valid) {
            nv++;
            if (r == R_OK) vok++;
            else {
                vbad++;
                printf("  DISCREPANCY valid rejected   tcId=%s (%s)  %s\n", c[0],
                       r == R_REJECTED ? "the library rejects it" : "the adapter did not call the library", c[6]);
            }
        } else {
            ni++;
            if (r == R_OK) { iacc++; printf("  DISCREPANCY INVALID ACCEPTED  tcId=%s  %s\n", c[0], c[6]); }
            else if (r == R_REJECTED) irlib++;
            else { irad++; nv_note(not_called, sizeof(not_called), c[0]); }
        }
    }
    printf("  %8s %8s %8s %8s %8s %10s %11s %9s %12s\n", "vectors", "valid", "ok", "fail", "invalid", "rej.lib",
           "rej.adapt", "ACCEPTED", "no_interface");
    printf("  %8ld %8ld %8ld %8ld %8ld %10ld %11ld %9ld %12ld\n", n, nv, vok, vbad, ni, irlib, irad, iacc, na);
    if (not_called[0]) printf("  invalid vectors the adapter did not pass to the library, tcId: %s\n", not_called);
    if (no_interface[0]) printf("  no interface in the library, tcId: %s\n", no_interface);
    printf("SUMMARY %s ML-DSA-%d verification: %ld vectors run, %ld without interface, DISCREPANCIES=%ld\n", lib_name(),
           p, n, na, vbad + iacc);
    return 0;
}

#endif
