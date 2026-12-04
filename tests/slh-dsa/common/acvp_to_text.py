#!/usr/bin/env python3
# SLH-DSA (FIPS 205), other languages: converts the NIST ACVP vectors to text, one file per mode and parameter set,
# and also writes our own edge cases ("own" cases: they are ours, not NIST's).
#
# Source: usnistgov/ACVP-Server, gen-val/json-files/SLH-DSA-{keyGen,sigGen,sigVer}-FIPS205/internalProjection.json
# (it carries inputs and expected results; in sigVer, testPassed and the reason).
#
# Usage:  python3 -I acvp_to_text.py <directory with keyGen/ sigGen/ sigVer/> <output directory>
# Writes <output>/{keygen,sign,verify,own}/<set>.txt.  Format (lower-case hex, fields separated by "|", empty
# field = empty string; the internal interface has no context):
#   K|tcId|set|skSeed|skPrf|pkSeed|sk|pk|comment
#   G|tcId|set|interface|prehash|hashAlg|det|expected|sk|pk|addrnd|msg|ctx|sig|comment
#   V|tcId|set|interface|prehash|hashAlg|expected|pk|msg|ctx|sig|comment
# interface = external | internal;  prehash = pure | preHash | none;  det = 1 (deterministic) | 0 (with the
# randomness addrnd);  expected = 1 (must sign / verify) | 0 (must be rejected).  In G lines, "sig" is the expected
# signature (empty when there is no reference signature: the program then signs, checks its own signature and records
# a fingerprint).
#
# Own cases (identifier P0..P10, comment "own: ..."), one of each per parameter set, built from the deterministic
# sigGen vector of the external pure interface with an empty context and a message longer than 256 bytes (every set
# has one). Let (sk, pk, M, S) be that vector, C = M[:256] and R = M[256:]:
#   P0  verify (pk, M, S, empty ctx)                          -> yes  (positive control with the NIST signature)
#   P1  sign with a 255-byte context                           -> yes  (and the signature must verify)
#   P2  sign R with the 256-byte context C                     -> error (FIPS 205, alg. 22: |ctx| > 255 => error).
#       If a library did not check this and wrote the length in one byte (256 mod 256 = 0), M' would be the same as
#       for (empty ctx, message C||R) and the signature would equal S: S is given in the sig field only to flag that.
#   P3  verify (pk, R, S, ctx = the 256-byte C)                -> no   (alg. 24: |ctx| > 255 => false; with the
#       truncation above, S would verify)
#   P4  sign an empty message (8-byte ctx)                     -> yes
#   P5  sign with an empty context (32-byte message)           -> yes
#   P6  sign an empty message with an empty context           -> yes
#   P7  verify with the signature one byte too short          -> no   (alg. 20: wrong |SIG| => false)
#   P8  verify with the signature one byte too long (0x00 appended) -> no
#   P9  verify with the public key one byte too short         -> no (rejected on import, or false)
#   P10 verify with the public key one byte too long          -> no
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import json
import os
import sys

src, dst = sys.argv[1], sys.argv[2]


def load(mode):
    with open(os.path.join(src, mode, "internalProjection.json")) as f:
        return json.load(f)


def write(sub, pset, lines):
    d = os.path.join(dst, sub)
    os.makedirs(d, exist_ok=True)
    with open(os.path.join(d, pset + ".txt"), "a") as f:
        for l in lines:
            f.write(l + "\n")


def x(s):
    return (s or "").lower()


# Empty the output so that the script can be run again.
for sub in ("keygen", "sign", "verify", "own"):
    d = os.path.join(dst, sub)
    if os.path.isdir(d):
        for f in os.listdir(d):
            os.remove(os.path.join(d, f))

counts = {}

# ---------- keyGen ----------
for g in load("keyGen")["testGroups"]:
    p = g["parameterSet"]
    l = [f"K|{t['tcId']}|{p}|{x(t['skSeed'])}|{x(t['skPrf'])}|{x(t['pkSeed'])}|{x(t['sk'])}|{x(t['pk'])}|keyGen AFT"
         for t in g["tests"]]
    write("keygen", p, l)
    counts[("keygen", p)] = counts.get(("keygen", p), 0) + len(l)

# ---------- sigGen ----------
own_base = {}
for g in load("sigGen")["testGroups"]:
    p, det, itf, ph = g["parameterSet"], g["deterministic"], g["signatureInterface"], g["preHash"]
    l = []
    for t in g["tests"]:
        ctx = x(t.get("context"))
        com = f"sigGen {'deterministic' if det else 'randomized'} {itf} {ph}" + (f" {t['hashAlg']}" if ph == "preHash" else "")
        l.append(f"G|{t['tcId']}|{p}|{itf}|{ph}|{t['hashAlg']}|{1 if det else 0}|1|{x(t['sk'])}|{x(t['pk'])}|"
                 f"{x(t.get('additionalRandomness'))}|{x(t['message'])}|{ctx}|{x(t['signature'])}|{com}")
        if det and itf == "external" and ph == "pure" and ctx == "" and len(t["message"]) // 2 > 256:
            own_base.setdefault(p, t)
    write("sign", p, l)
    counts[("sign", p)] = counts.get(("sign", p), 0) + len(l)

# ---------- sigVer ----------
for g in load("sigVer")["testGroups"]:
    p, itf, ph = g["parameterSet"], g["signatureInterface"], g["preHash"]
    l = []
    for t in g["tests"]:
        com = f"sigVer {itf} {ph}: {t['reason']}"
        l.append(f"V|{t['tcId']}|{p}|{itf}|{ph}|{t['hashAlg']}|{1 if t['testPassed'] else 0}|{x(t['pk'])}|"
                 f"{x(t['message'])}|{x(t.get('context'))}|{x(t['signature'])}|{com}")
    write("verify", p, l)
    counts[("verify", p)] = counts.get(("verify", p), 0) + len(l)

# ---------- own cases ----------
for p, t in sorted(own_base.items()):
    sk, pk, m, s = x(t["sk"]), x(t["pk"]), x(t["message"]), x(t["signature"])
    c, r = m[:512], m[512:]
    ctx255 = bytes((i * 7 + 1) % 256 for i in range(255)).hex()
    msg32 = bytes(range(32)).hex()
    ctx8 = "0102030405060708"
    G = lambda i, exp, msg, ctx, sig, com: f"G|{i}|{p}|external|pure|none|1|{exp}|{sk}|{pk}||{msg}|{ctx}|{sig}|own: {com}"
    V = lambda i, exp, key, msg, ctx, sig, com: f"V|{i}|{p}|external|pure|none|{exp}|{key}|{msg}|{ctx}|{sig}|own: {com}"
    l = [
        V("P0", 1, pk, m, "", s, f"control: NIST signature (sigGen tcId {t['tcId']}), empty context"),
        G("P1", 1, msg32, ctx255, "", "sign with a 255-byte context"),
        G("P2", 0, r, c, s, "sign with a 256-byte context (must fail)"),
        V("P3", 0, pk, r, c, s, "verify with a 256-byte context (must be false)"),
        G("P4", 1, "", ctx8, "", "sign an empty message"),
        G("P5", 1, msg32, "", "", "sign with an empty context"),
        G("P6", 1, "", "", "", "sign an empty message with an empty context"),
        V("P7", 0, pk, m, "", s[:-2], "signature one byte too short"),
        V("P8", 0, pk, m, "", s + "00", "signature one byte too long"),
        V("P9", 0, pk[:-2], m, "", s, "public key one byte too short"),
        V("P10", 0, pk + "00", m, "", s, "public key one byte too long"),
    ]
    write("own", p, l)
    counts[("own", p)] = len(l)

for (mode, p), n in sorted(counts.items()):
    print(f"{mode:9s} {p:20s} {n}")
