#!/usr/bin/env python3
"""Convert Wycheproof's mldsa_NN_verify_test.json into text, one vector per line.

Format:   tcId|result|pk|msg|ctx|sig|comment   (bytes in hexadecimal)

With "control" it writes a negative-control file: the expected result of the first valid vector and of the first
invalid one is inverted (the comment starts with "CONTROL"). An adapter that counts correctly must give exactly
2 discrepancies there, both in CONTROL vectors.

Usage:  python3 -I mldsa_verify_to_text.py <testvectors_v1 directory> <44|65|87> [control] > mldsa_65.txt

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import json
import os
import sys

directory, p = sys.argv[1], sys.argv[2]
control = len(sys.argv) > 3 and sys.argv[3] == "control"
name = f"mldsa_{p}_verify_test.json"
data = json.load(open(os.path.join(directory, name), encoding="utf-8"))
inverted = set()
n = 0
for group in data["testGroups"]:
    pk = group.get("publicKey", "")
    for t in group["tests"]:
        n += 1
        res = t["result"]
        com = (t.get("comment", "") + " " + ",".join(t.get("flags", []))).replace("|", "/").strip()
        if control and res in ("valid", "invalid") and res not in inverted:
            inverted.add(res)
            res = "invalid" if res == "valid" else "valid"
            com = "CONTROL " + com
        print("|".join([str(t["tcId"]), res, pk, t.get("msg", ""), t.get("ctx", ""), t.get("sig", ""), com]))
print(f"ML-DSA-{p}: {name} {n}", file=sys.stderr)
