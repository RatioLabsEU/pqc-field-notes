#!/usr/bin/env python3
# SLH-DSA, other languages: summarizes the logs written by languages.sh (results/<library>.log).
#   1) Table per library and mode (adding up the 12 parameter sets): vectors, pass, valid rejected, INVALID ACCEPTED,
#      different, signatures not verifying, no interface; and which parameter sets were run in each mode.
#   2) Comparison of the fingerprints of the own cases that have no reference signature (P1, P4, P5, P6: deterministic
#      signing): every deterministic library should give the same signature for the same parameter set and case.
# If the same (library, mode, parameter set) appears several times in the logs (because it was run again, or because
# one pass was only a sample), the one with more vectors counts and, if equal, the last one.
# Usage:  python3 -I summarize_logs.py <log>...
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import re
import sys
from collections import defaultdict

TOT = re.compile(r"^(?P<lib>.+?) · (?P<mode>keyGen|sigGen|sigVer|own) · (?P<set>SLH-DSA-\S+): (?P<n>\d+) vectors \| "
                 r"pass (?P<p>\d+) \| valid rejected (?P<vr>\d+) \| INVALID ACCEPTED (?P<ia>\d+) \| different (?P<d>\d+) \| "
                 r"signatures not verifying (?P<nv>\d+) \| no interface (?P<ni>\d+)")
FPR = re.compile(r"^# fingerprints (?P<lib>.+) (?P<set>SLH-DSA-\S+): (?P<h>.*)$")

last = {}
fingerprints = defaultdict(dict)   # (set, case) -> {lib: fingerprint}
for logfile in sys.argv[1:]:
    for line in open(logfile, encoding="utf-8", errors="replace"):
        m = TOT.match(line)
        if m:
            v = tuple(int(m[k]) for k in ("n", "p", "vr", "ia", "d", "nv", "ni"))
            k = (m["lib"], m["mode"], m["set"])
            if k not in last or v[0] >= last[k][0]:
                last[k] = v
            continue
        m = FPR.match(line.rstrip("\n"))
        if m:
            for pair in m["h"].split():
                case, h = pair.split("=")
                fingerprints[(m["set"], case)][m["lib"]] = h

total = defaultdict(lambda: [0] * 7)
sets = defaultdict(list)
for (lib, mode, pset), v in sorted(last.items()):
    s = total[(lib, mode)]
    for i, n in enumerate(v):
        s[i] += n
    sets[(lib, mode)].append(pset.replace("SLH-DSA-", ""))

print(f"{'library':38s} {'mode':8s} {'vect':>5s} {'pass':>5s} {'v.rej':>6s} {'i.acc':>6s} {'diff':>4s} {'no.ver':>6s} {'no.int':>7s}  sets")
for (lib, mode), s in sorted(total.items()):
    j = sets[(lib, mode)]
    js = "all 12" if len(j) == 12 else ", ".join(j)
    print(f"{lib[:38]:38s} {mode:8s} {s[0]:5d} {s[1]:5d} {s[2]:6d} {s[3]:6d} {s[4]:4d} {s[5]:6d} {s[6]:7d}  {js}")

print("\nFingerprints of the deterministic signatures of the own cases (first 8 bytes of SHA-256 of the signature):")
differ = 0
for (pset, case), by_lib in sorted(fingerprints.items()):
    values = set(by_lib.values())
    if len(values) > 1:
        differ += 1
        print(f"  DIFFER {pset} {case}: " + "; ".join(f"{l}={h}" for l, h in sorted(by_lib.items())))
print(f"  {len(fingerprints)} (parameter set, case) pairs with a fingerprint; in {differ} not all libraries agree.")
libs_f = sorted({l for d in fingerprints.values() for l in d})
print("  Libraries with fingerprints: " + ", ".join(libs_f))
