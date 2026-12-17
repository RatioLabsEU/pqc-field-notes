#!/usr/bin/env python3
"""Counts the vectors that have an input of a length the standard does not allow.

Input: the text files written by ../major-libraries/wycheproof_to_text.py and mlkem_to_text.py.
Usage: count_lengths.py <mldsa_NN.txt or mlkem_NNN.txt> ...

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import collections
import os
import sys

PK = {"44": 1312, "65": 1952, "87": 2592}
SIG = {"44": 2420, "65": 3309, "87": 4627}
EK = {"512": 800, "768": 1184, "1024": 1568}
DK = {"512": 1632, "768": 2400, "1024": 3168}
CT = {"512": 768, "768": 1088, "1024": 1568}

for path in sys.argv[1:]:
    alg, p = os.path.basename(path)[:-4].split("_")
    total, found = 0, collections.defaultdict(list)
    for line in open(path, encoding="utf-8"):
        x = line.rstrip("\r\n").split("|")
        size = [len(f) // 2 for f in x]
        total += 1
        if alg == "mldsa":      # tcId|result|public key|message|context|signature|comment
            tcid, result = x[0], x[1]
            checks = (("public key", size[2] != PK[p]), ("signature", size[5] != SIG[p]), ("context over 255 bytes", size[4] > 255))
        elif x[0] == "D":       # D|tcId|result|seed|ek|c|K|comment
            tcid, result = x[1], x[2]
            checks = (("seed", size[3] != 64), ("ciphertext", size[5] != CT[p]))
        elif x[0] == "E":       # E|tcId|result|m|ek|c|K|comment
            tcid, result = x[1], x[2]
            checks = (("encapsulation randomness", size[3] != 32), ("encapsulation key", size[4] != EK[p]))
        else:                   # X|tcId|result|dk|c|K||comment
            tcid, result = x[1], x[2]
            checks = (("decapsulation key", size[3] != DK[p]), ("ciphertext", size[4] != CT[p]))
        for what, wrong in checks:
            if wrong:
                found[what].append(tcid)
                if result != "invalid":
                    sys.exit("%s tcId %s has a wrong length and is not marked invalid" % (path, tcid))
    print("%-10s %d vectors; wrong length: %s" % (os.path.basename(path)[:-4], total,
          ", ".join("%s %d" % (k, len(v)) for k, v in sorted(found.items())) or "none"))
    if "context over 255 bytes" in found:
        print("           context over 255 bytes: tcId " + " ".join(found["context over 255 bytes"]))
