#!/usr/bin/env python3
# Converts the Wycheproof ML-DSA SIGNING vectors (mldsa_NN_sign_seed_test.json and mldsa_NN_sign_noseed_test.json,
# commit 65ca494727a5) into one line of text per vector, read by every program outside C (Go, Java, Rust, Zig, Python,
# JavaScript, C#, Swift, PHP, Dart).
#
# Usage:  python3 -I vectors_to_text.py <testvectors_v1 directory> <44|65|87>  > sign_<NN>.txt
#
# Format (fields separated by "|", 13 fields):
#   tcId|result|type|key|skexp|pk|msg|ctx|mu|rnd|sig|flags|comment
#   - tcId: "s<n>" for mldsa_NN_sign_seed_test.json, "n<n>" for mldsa_NN_sign_noseed_test.json
#   - result: valid | invalid
#   - type: "seed" (privateSeed, 32 bytes when valid) or "sk" (privateKey, expanded private key)
#   - key: the seed or the expanded key of the group, in hex (it may have the wrong length: that is what is tested)
#   - skexp: only in the seed vectors: the expanded key derived from the seed with dilithium-py (for the libraries that
#            only import an expanded key); "-" if there is none (seed of the wrong length, or type sk)
#   - pk: public key of the group, or "-" if the group has none
#   - msg, ctx, mu, rnd: in hex; "-" means the field is NOT in the vector (unlike "" = present and empty).
#       msg "-"  -> "Internal" vector: it can only be signed with external mu
#       ctx "-"  -> no context (the same as the empty context)
#       rnd "-"  -> deterministic signature (rnd = 32 zero bytes)
#   - sig: expected signature in hex (empty in the invalid vectors)
#   - flags: comma-separated
#   - comment: the "comment" of the vector
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import json, os, sys

directory, p = sys.argv[1], sys.argv[2]
try:
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
    REF = {"44": ML_DSA_44, "65": ML_DSA_65, "87": ML_DSA_87}[p]
except ImportError:
    REF = None
    print("warning: no dilithium-py, expanded keys are not derived", file=sys.stderr)


def field(t, k):
    return t[k] if k in t else "-"


n_derived = 0
for file_kind, prefix in (("seed", "s"), ("noseed", "n")):
    j = json.load(open(os.path.join(directory, f"mldsa_{p}_sign_{file_kind}_test.json")))
    assert j["algorithm"] == f"ML-DSA-{p}"
    for g in j["testGroups"]:
        assert g["type"] == "MlDsaSign"
        if "privateSeed" in g:
            kind, key = "seed", g["privateSeed"]
        else:
            kind, key = "sk", g["privateKey"]
        pk = g.get("publicKey") or "-"
        skexp = "-"
        if kind == "seed" and len(key) == 64 and REF is not None:
            dpk, dsk = REF.key_derive(bytes.fromhex(key))
            # check: the derived public key must be the one of the vector
            assert pk == "-" or dpk.hex() == pk, f"derived pk differs in the seed group {key}"
            skexp = dsk.hex()
            n_derived += 1
        for t in g["tests"]:
            comment = t.get("comment", "").replace("|", "/")
            print("|".join([prefix + str(t["tcId"]), t["result"], kind, key, skexp, pk,
                            field(t, "msg"), field(t, "ctx"), field(t, "mu"), field(t, "rnd"),
                            t.get("sig", ""), ",".join(t.get("flags", [])), comment]))
print(f"ML-DSA-{p}: {n_derived} seed groups with derived expanded key (pk checked)", file=sys.stderr)
