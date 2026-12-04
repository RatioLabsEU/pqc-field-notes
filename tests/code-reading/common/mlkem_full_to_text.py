#!/usr/bin/env python3
"""Convert ALL the Wycheproof ML-KEM vector files (JSON) into text, one vector per line.

It is the usual three-file converter with one more file: mlkem_NNN_keygen_seed_test.json.

Line types (bytes in hexadecimal; the comment also carries the flags):
  K|tcId|result|seed|ek|dk||comment      generate the key pair from the seed d||z and compare ek and dk
  D|tcId|result|seed|ek|c|K|comment      generate the key pair from the seed and decapsulate c
  E|tcId|result|m|ek|c|K|comment         encapsulate with the randomness m
  X|tcId|result|dk|c|K||comment          decapsulate with the expanded private key dk

Usage:  python3 -I mlkem_full_to_text.py <testvectors_v1 directory> <512|768|1024> [control] > mlkem_768.txt

With "control" it writes a negative-control file: in each JSON file the expected result of the first valid vector
and of the first invalid one is inverted (comment "CONTROL"). An adapter that counts correctly must give exactly one
discrepancy there for each inverted vector (7 per parameter set: keygen has no invalid vectors).

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import json
import os
import sys

directory, p = sys.argv[1], sys.argv[2]
control = len(sys.argv) > 3 and sys.argv[3] == "control"
count = {}


def tests(name):
    path = os.path.join(directory, name)
    if not os.path.exists(path):
        print(f"MISSING {name}", file=sys.stderr)
        return
    inverted = set()
    for g in json.load(open(path, encoding="utf-8"))["testGroups"]:
        for t in g["tests"]:
            count[name] = count.get(name, 0) + 1
            com = (t.get("comment", "") + " " + ",".join(t.get("flags", []))).replace("|", "/").strip()
            if control and t["result"] in ("valid", "invalid") and t["result"] not in inverted:
                inverted.add(t["result"])
                t = dict(t, result="invalid" if t["result"] == "valid" else "valid")
                com = "CONTROL " + com
            yield t, com


for t, com in tests(f"mlkem_{p}_keygen_seed_test.json"):
    print("|".join(["K", str(t["tcId"]), t["result"], t.get("seed", ""), t.get("ek", ""), t.get("dk", ""), "", com]))
for t, com in tests(f"mlkem_{p}_test.json"):
    print("|".join(["D", str(t["tcId"]), t["result"], t.get("seed", ""), t.get("ek", ""), t.get("c", ""), t.get("K", ""), com]))
for t, com in tests(f"mlkem_{p}_encaps_test.json"):
    print("|".join(["E", str(t["tcId"]), t["result"], t.get("m", ""), t.get("ek", ""), t.get("c", ""), t.get("K", ""), com]))
for t, com in tests(f"mlkem_{p}_semi_expanded_decaps_test.json"):
    print("|".join(["X", str(t["tcId"]), t["result"], t.get("dk", ""), t.get("c", ""), t.get("K", ""), "", com]))

print(f"ML-KEM-{p}: " + ", ".join(f"{k} {v}" for k, v in count.items()), file=sys.stderr)
