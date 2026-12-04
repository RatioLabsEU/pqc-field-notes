#!/usr/bin/env python3
"""Reads the output of poc.c and says what the implicit-rejection secret is.   Usage:  ./poc | python3 check.py"""
import hashlib
import sys

for line in sys.stdin:
    x = line.strip().split("|")
    if len(x) < 6:
        print(f"ML-KEM-{x[0]}: error")
        continue
    p, z1, z2, c, k1, k2 = x
    z1, z2, c = bytes.fromhex(z1), bytes.fromhex(z2), bytes.fromhex(c)
    fips = (hashlib.shake_256(z1 + c).hexdigest(32), hashlib.shake_256(z2 + c).hexdigest(32))
    no_z = hashlib.shake_256(c[:32] + c[104:]).hexdigest(32)
    what = "J(z||c) as in FIPS 203" if (k1, k2) == fips else \
           "SHAKE256(c[0:32] || c[104:]) -- z is not used" if k1 == k2 == no_z else "some other value"
    print(f"ML-KEM-{p:<4}: {what:<46} | depends on z: {'yes' if k1 != k2 else 'NO'}")
