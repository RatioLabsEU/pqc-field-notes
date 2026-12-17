/* Passes to a library, with their real length, the ML-KEM seeds of Wycheproof that are not 64 bytes long. The shared
 * harness ../major-libraries/mlkem_harness.h rejects those vectors itself.
 *
 * Each adapter defines:
 *   const char* lib_name(void);
 *   void lib_init(void);
 *   int lib_keygen(int p, seed, nseed);     1 = the library made the key, 0 = it refused, -1 = p not in the library
 *
 * Every seed is in a buffer of exactly its length, so that a memory checker sees a read past its end. The seeds of the
 * right length are passed too: the library must take them all, or the adapter is wrong.
 * CONTROL=pad in the environment: each wrong seed is cut or padded with zeros to 64 bytes before the call, as a library
 * without a length check would do. Then they must all be accepted, or this program would not see the defect.
 *
 * Usage:  <program> <mlkem_NNN.txt> <512|768|1024>
 *
 * Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
 */
#ifndef SEEDS_H
#define SEEDS_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

const char* lib_name(void);
void lib_init(void);
int lib_keygen(int p, const uint8_t* seed, size_t nseed);

int main(int argc, char** argv)
{
    static char line[100000];
    FILE* f = argc > 2 ? fopen(argv[1], "r") : NULL;
    int p = argc > 2 ? atoi(argv[2]) : 0;
    int pad = getenv("CONTROL") != NULL && strcmp(getenv("CONTROL"), "pad") == 0;
    long wrong = 0, refused = 0, accepted = 0, right = 0, made = 0, none = 0;

    if (f == NULL) { printf("usage: program <mlkem_NNN.txt> <512|768|1024>\n"); return 2; }
    lib_init();
    while (fgets(line, sizeof(line), f)) {
        char *x[4], *q = line;
        uint8_t* b;
        size_t n, i, size;
        int r;
        if (line[0] != 'D') continue;       /* D|tcId|result|seed|ek|c|K|comment */
        for (i = 0; i < 4; i++) { x[i] = q; q = strchr(q, '|'); if (q == NULL) { printf("malformed line\n"); return 2; } *q++ = 0; }
        n = strlen(x[3]) / 2;
        size = pad && n != 64 ? 64 : n;
        b = (uint8_t*)calloc(size ? size : 1, 1);
        for (i = 0; i < n && i < size; i++) {
            unsigned v;
            if (sscanf(x[3] + 2 * i, "%2x", &v) != 1) { printf("malformed hexadecimal\n"); return 2; }
            b[i] = (uint8_t)v;
        }
        r = lib_keygen(p, b, size);
        free(b);
        if (r < 0) { none++; continue; }
        if (n == 64) { right++; made += r == 1; continue; }
        wrong++;
        if (r == 1) { accepted++; if (!pad) printf("  WRONG LENGTH ACCEPTED  tcId=%s  %zu bytes\n", x[1], n); }
        else refused++;
    }
    printf("%-18s ML-KEM-%-4d", lib_name(), p);
    if (none > 0) { printf(" not in the library\n"); return 0; }
    printf(" seeds of the wrong length: %ld, refused %ld, ACCEPTED=%ld | of 64 bytes: %ld, accepted %ld\n", wrong, refused, accepted, right, made);
    return 0;
}
#endif
