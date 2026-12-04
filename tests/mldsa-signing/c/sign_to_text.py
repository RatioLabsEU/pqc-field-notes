#!/usr/bin/env python3
"""Convert a Wycheproof ML-DSA SIGNING vector file (JSON) into one line per vector.

Input files: testvectors_v1/mldsa_{44,65,87}_sign_seed_test.json and mldsa_{44,65,87}_sign_noseed_test.json
(C2SP/wycheproof, commit 65ca494727a5).

Output format (fields separated by "|", bytes in hexadecimal):

    origin|tcId|result|flags|key|pk|msg|ctx|mu|rnd|sig|comment

  origin   "seed" (sign_seed file: the key is privateSeed, 32 bytes) or "expanded" (sign_noseed file: the key is
           privateKey, the FIPS 204 expanded private key, 2560/4032/4896 bytes)
  result   "valid" or "invalid"
  flags    the vector's "flags", separated by commas (ValidSignature, InvalidPrivateKey, Internal...)
  key      the seed or the expanded private key
  pk       the group's public key (empty if the group has none)
  msg      the message; "-" if the vector has none ("Internal" vectors, which only carry mu)
  ctx      the context; "-" if the vector has none (the same as the empty context of FIPS 204)
  mu       the vector's mu (64 bytes) or empty
  rnd      the vector's rnd (32 bytes) or empty: empty means deterministic signing (rnd = 32 zero bytes)
  sig      the expected signature (empty for invalid vectors)
  comment  the vector's comment, without "|"

Usage:  sign_to_text.py <file .json>  >  <file .txt>

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import json
import sys

path = sys.argv[1]
data = json.load(open(path, encoding="utf-8"))
from_seed = "_sign_seed_" in path
for group in data["testGroups"]:
    if group.get("type") != "MlDsaSign":
        raise SystemExit("unexpected group type: %r" % group.get("type"))
    key = group.get("privateSeed" if from_seed else "privateKey")
    if key is None:
        raise SystemExit("group without a private key in %s" % path)
    pk = group.get("publicKey") or ""
    for t in group["tests"]:
        comment = t.get("comment", "").replace("|", "/").strip()
        print("|".join([
            "seed" if from_seed else "expanded",
            str(t["tcId"]),
            t["result"],
            ",".join(t.get("flags", [])),
            key,
            pk,
            t["msg"] if "msg" in t else "-",
            t["ctx"] if "ctx" in t else "-",
            t.get("mu", ""),
            t.get("rnd", ""),
            t.get("sig", ""),
            comment,
        ]))
