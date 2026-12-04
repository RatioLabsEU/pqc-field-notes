#!/usr/bin/env python3
# Classifies the raw output of a signing program against the expected vectors.
#
# Usage:  python3 -I classify.py <sign_NN.txt> <raw output> <name for the total line>
#
# Each program writes one line per vector:   tcId|status|data[|via]
#   status = sig          data = signature in hex, made with the vector's rnd (or a zero rnd if the vector has none)
#            random       data = signature in hex, made with the library's own randomness (it cannot be compared:
#                         here it is checked that it verifies with the vector's public key, with dilithium-py)
#            error        data = message: the library refused (when importing the key or when signing)
#            nointerface  data = reason: the public interface cannot express this vector
#   via (optional) = how the key or the message went in: seed | expanded | derived-expanded | mu ...
#
# The lines that start with two spaces are detail lines (one per vector that does not pass or has no interface) and
# are grouped afterwards by comment; the total line is not indented.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import sys
from collections import Counter

from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87

fvec, fout, name = sys.argv[1], sys.argv[2], sys.argv[3]
p = fvec.rsplit("_", 1)[1].split(".")[0]
REF = {"44": ML_DSA_44, "65": ML_DSA_65, "87": ML_DSA_87}[p]


def verify_mu(pk, mu, sig):
    """Verify_internal of FIPS 204 (algorithm 8) with mu already computed; a copy of dilithium-py without the mu step."""
    R = REF
    rho, t1 = R._unpack_pk(pk)
    try:
        c_tilde, z, h = R._unpack_sig(sig)
    except ValueError:
        return False
    if h.sum_hint() > R.omega or z.check_norm_bound(R.gamma_1 - R.beta):
        return False
    A_hat = R._expand_matrix_from_seed(rho)
    c = R.R.sample_in_ball(c_tilde, R.tau).to_ntt()
    t1 = t1.scale(1 << R.d).to_ntt()
    w = ((A_hat @ z.to_ntt()) - t1.scale(c)).from_ntt()
    w_prime = h.use_hint(w, 2 * R.gamma_2)
    return c_tilde == R._h(mu + w_prime.bit_pack_w(R.gamma_2), R.c_tilde_bytes)


def verifies(v, sig):
    """Does the signature produced verify with the vector's public key? (by message and context, or by mu)."""
    try:
        pk = bytes.fromhex(v["pk"])
        if v["msg"] != "-":
            ctx = bytes.fromhex(v["ctx"]) if v["ctx"] != "-" else b""
            return len(ctx) <= 255 and REF.verify(pk, bytes.fromhex(v["msg"]), sig, ctx)
        return verify_mu(pk, bytes.fromhex(v["mu"]), sig)
    except Exception:
        return False


FIELDS = "tcId result type key skexp pk msg ctx mu rnd sig flags comment".split()
vec = {}
order = []
for line in open(fvec):
    c = line.rstrip("\n").split("|", 12)
    v = dict(zip(FIELDS, c))
    vec[v["tcId"]] = v
    order.append(v["tcId"])

out = {}
for line in open(fout, errors="replace"):
    c = line.rstrip("\n").split("|")
    if len(c) >= 3 and c[0] in vec:
        out[c[0]] = (c[1], c[2], c[3] if len(c) > 3 else "")

n = Counter()
via = Counter()
detail = []
for t in order:
    v = vec[t]
    valid = v["result"] == "valid"
    label = f"[{v['flags']}] {v['comment']}"
    if t not in out:
        n["no result"] += 1
        detail.append(f"  NO RESULT (the program wrote nothing)  tcId={t}  {label}")
        continue
    status, data, how = out[t]
    if how:
        via[how] += 1
    if status == "nointerface":
        n["no interface"] += 1
        # without the comment, so that they group by reason and flags
        detail.append(f"  no interface ({data})  [{v['result']}: {v['flags']}]")
    elif status == "error":
        if valid:
            n["valid rejected"] += 1
            detail.append(f"  valid rejected  tcId={t}  {label}  <{data[:120]}>")
        else:
            n["pass: rejection"] += 1
    elif status in ("sig", "random"):
        try:
            s = bytes.fromhex(data)
        except ValueError:
            s = b""
        if not valid:
            n["INVALID ACCEPTED"] += 1
            detail.append(f"  INVALID ACCEPTED ({'signature of ' + str(len(s)) + ' bytes'})  tcId={t}  {label}")
        elif status == "sig":
            if data.lower() == v["sig"].lower():
                n["pass: identical signature"] += 1
            else:
                n["valid DIFFERENT"] += 1
                ok = verifies(v, s)
                detail.append(f"  valid DIFFERENT (different signature, {'verifies' if ok else 'does NOT verify'})  tcId={t}  {label}")
        else:
            if verifies(v, s):
                n["pass: verified only"] += 1
                detail.append(f"  verified only (signed with the library's own randomness; verifies with the vector's pk)  tcId={t}  {label}")
            else:
                n["valid SIGNATURE DOES NOT VERIFY"] += 1
                detail.append(f"  valid SIGNATURE DOES NOT VERIFY (random signature)  tcId={t}  {label}")
    else:
        n["no result"] += 1
        detail.append(f"  NO RESULT (status \"{status}\")  tcId={t}  {label}")

for d in detail:
    print(d)
passed = n["pass: identical signature"] + n["pass: verified only"] + n["pass: rejection"]
tested = len(order) - n["no interface"]
print(f"{name:<40} vectors={len(order)} tested={tested} pass={passed} "
      f"(identical signature {n['pass: identical signature']}, verified only {n['pass: verified only']}, correct rejection {n['pass: rejection']})   "
      f"INVALID ACCEPTED={n['INVALID ACCEPTED']}   valid rejected={n['valid rejected']}   valid DIFFERENT={n['valid DIFFERENT']}"
      f"   signature does not verify={n['valid SIGNATURE DOES NOT VERIFY']}   no interface={n['no interface']}   no result={n['no result']}"
      + (f"   [via: {', '.join(f'{k} {c}' for k, c in sorted(via.items()))}]" if via else ""))
