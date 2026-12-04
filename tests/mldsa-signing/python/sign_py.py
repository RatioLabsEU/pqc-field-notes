#!/usr/bin/env python3
"""Wycheproof ML-DSA signing vectors against PyPI packages.

Usage:  python3 -I sign_py.py <dilithium|pqcrypto> <sign_NN.txt> <44|65|87> <msg|mu>

Writes one raw line per vector, "tcId|status|data|via", which common/classify.py compares with the expected result
(statuses: sig, random, error, nointerface; vector format in common/vectors_to_text.py).

Public interfaces, read in the installed package:
  dilithium-py 1.5.1 (dilithium_py/ml_dsa/ml_dsa.py):
    ML_DSA_NN.key_derive(seed) -> (pk, expanded sk); sign(sk, m, ctx, deterministic): deterministic (rnd = 0) or with
    its own randomness, without a chosen rnd (the rnd only goes in through _sign_internal, which is private);
    sign_external_mu(sk, mu, deterministic) signs an external mu (documented as "for experimentation", but public).
    Note: classify.py also verifies the random signatures with dilithium-py, so for this package the "Randomized"
    vector is checked against itself.
  pqcrypto 1.0.0 (backbone-hq; pqcrypto/sign/__init__.py): pqcrypto.sign.ml_dsa_NN.keygen() only at random (no
    seed), sign(expanded sk, msg, context=None) always with randomness (checked: two signatures of the same message
    differ). No external mu. The seed vectors are signed with the expanded key derived from the seed with
    dilithium-py (skexp field of the file, via "expanded-derived"); all its signatures are "random".

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import importlib.metadata
import sys

package, file, pset, mode = sys.argv[1:5]


def field(s):
    return None if s == "-" else bytes.fromhex(s)


def clean(s):
    return str(s).replace("|", "/").replace("\n", " ").replace("\r", " ")[:160]


if package == "dilithium":
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

    D = {"44": ML_DSA_44, "65": ML_DSA_65, "87": ML_DSA_87}[pset]
    print("dilithium-py", importlib.metadata.version("dilithium-py"), file=sys.stderr)

    def sign(v):
        if v["type"] == "seed":
            _, sk = D.key_derive(v["key"])
            via = "seed"
        else:
            sk, via = v["key"], "expanded"
        det = v["rnd"] is None   # with an rnd in the vector: it cannot be set, so it signs with its own randomness
        status = "sig" if det else "random"
        if v["msg"] is None or (mode == "mu" and v["mu"] is not None):
            return status, D.sign_external_mu(sk, v["mu"], deterministic=det).hex(), via + "+mu"
        ctx = v["ctx"] if v["ctx"] is not None else b""
        return status, D.sign(sk, v["msg"], ctx, deterministic=det).hex(), via

elif package == "pqcrypto":
    import importlib

    importlib.import_module("pqcrypto.sign")
    M = importlib.import_module(f"pqcrypto.sign.ml_dsa_{pset}")
    print("pqcrypto", importlib.metadata.version("pqcrypto"), file=sys.stderr)

    def sign(v):
        if v["msg"] is None:
            return "nointerface", "pqcrypto does not sign with external μ", ""
        if v["type"] == "seed":
            if v["skexp"] is None:
                return "nointerface", "pqcrypto does not import seeds (and this one gives no expanded key)", ""
            sk, via = v["skexp"], "expanded-derived"
        else:
            sk, via = v["key"], "expanded"
        return "random", M.sign(sk, v["msg"], context=v["ctx"]).hex(), via

else:
    sys.exit("Usage: sign_py.py <dilithium|pqcrypto> <sign_NN.txt> <44|65|87> <msg|mu>")

out = []
for line in open(file):
    c = line.rstrip("\n").split("|", 12)
    if len(c) < 13:
        continue
    v = {"tc": c[0], "type": c[2], "key": bytes.fromhex(c[3]), "skexp": field(c[4]), "msg": field(c[6]),
         "ctx": field(c[7]), "mu": field(c[8]), "rnd": field(c[9])}
    try:
        status, data, via = sign(v)
    except Exception as e:   # rejection by the library (ValueError, etc.)
        status, data, via = "error", f"{type(e).__name__}: {e}", ""
    if status in ("error", "nointerface"):
        data = clean(data)
    out.append(f"{v['tc']}|{status}|{data}|{via}")
print("\n".join(out))
