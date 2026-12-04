#!/usr/bin/env python3
"""Negative control for the ML-DSA SIGNING vectors (text written by sign_to_text.py).

Reads the text from standard input and inverts the expected result of the first valid vector and of the first
invalid one that are not "Internal" (the "Internal" vectors carry only mu, and not every library signs an external
mu). The comment of the inverted vectors starts with "CONTROL". Line format:
origin|tcId|result|flags|key|pk|msg|ctx|mu|rnd|sig|comment

If the library has an interface for those two vectors, the harness sign_harness.h must print two discrepancy lines
with "CONTROL": the inverted valid vector comes out as "INVALID ACCEPTED" and the inverted invalid one as
"valid rejected".

Usage:  python3 -I sign_control.py < sign_65_noseed.txt > sign_control_65_noseed.txt

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import sys

inverted = set()
for line in sys.stdin:
    c = line.rstrip("\r\n").split("|")
    if len(c) == 12 and c[2] in ("valid", "invalid") and c[2] not in inverted and "Internal" not in c[3]:
        inverted.add(c[2])
        c[2] = "invalid" if c[2] == "valid" else "valid"
        c[11] = "CONTROL " + c[11]
    print("|".join(c))
