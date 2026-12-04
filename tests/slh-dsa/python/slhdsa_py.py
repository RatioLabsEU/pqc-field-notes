#!/usr/bin/env python3
# SLH-DSA (FIPS 205): NIST ACVP vectors and our own edge cases against PyPI packages with their own implementation,
# through their public interface.
# Usage:  python3 -I slhdsa_py.py <slhdsa|pqcrypto> <file.txt>...
#   slhdsa   = the "SLH-DSA" package on PyPI (module slhdsa, github.com/colinxu2020/slhdsa); pure Python, with wheels
#              compiled with mypyc for CPython
#   pqcrypto = the "pqcrypto" 1.0.0 package on PyPI (backbone-hq), a wrapper around its own Rust code (see below)
#
# Interface and conventions of SLH-DSA 0.2.5, read in slhdsa/slhdsa.py and slhdsa/lowlevel/slhdsa.py:
#   There is no key generation from seeds (KeyPair.gen uses secrets.token_bytes). But the SecretKey constructor
#     (SecretKey.from_digest(sk, par)) recomputes PK.root with xmss_node(SK.seed, 0, h', PK.seed) and raises
#     SLHDSAKeyException ("Invalid secret key") if it does not match: the keyGen vectors are run that way, indirectly
#     (pass = the root the library computes is NIST's), and, as a negative control, one bit of the root is flipped
#     (it must raise). The README says so.
#   SecretKey.sign_pure(msg, randomize, ctx) = Algorithm 22; randomize=False uses opt_rand = PK.seed; True uses
#     secrets.token_bytes (addrnd cannot be set): those signatures are only checked by verifying them. ValueError if
#     |ctx| > 255.
#   SecretKey.sign_hash(msg, randomize, ctx, prehash) = Algorithm 23; prehash is a function that returns
#     OID || PH(M) (documented): it is given the 12 ACVP functions built with hashlib (SHAKE128 of 32 bytes,
#     SHAKE256 of 64).
#   SecretKey.sign(msg, randomize) / PublicKey.verify(msg, sig): "Bare" signing (documented as the one of the initial
#     draft): it is slh_sign_internal / slh_verify_internal without formatting M', and it is used for the "internal"
#     groups.
#   PublicKey.from_digest(pk, par): SLHDSAKeyException if the length is not 2n. verify_pure(msg, sig, ctx) -> bool
#     (false if the signature does not have the right length; ValueError if |ctx| > 255). verify_hash(msg, sig, ctx,
#     prehash).
# An exception from the library counts as a rejection; its class and message are recorded.
#
# Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
import hashlib
import sys
import time

package, files = sys.argv[1], sys.argv[2:]

OID = b'\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02'
HASHES = {  # ACVP name -> (last byte of the OID, function)
    'SHA2-256': (0x01, lambda m: hashlib.sha256(m).digest()),
    'SHA2-384': (0x02, lambda m: hashlib.sha384(m).digest()),
    'SHA2-512': (0x03, lambda m: hashlib.sha512(m).digest()),
    'SHA2-224': (0x04, lambda m: hashlib.sha224(m).digest()),
    'SHA2-512/224': (0x05, lambda m: hashlib.new('sha512_224', m).digest()),
    'SHA2-512/256': (0x06, lambda m: hashlib.new('sha512_256', m).digest()),
    'SHA3-224': (0x07, lambda m: hashlib.sha3_224(m).digest()),
    'SHA3-256': (0x08, lambda m: hashlib.sha3_256(m).digest()),
    'SHA3-384': (0x09, lambda m: hashlib.sha3_384(m).digest()),
    'SHA3-512': (0x0a, lambda m: hashlib.sha3_512(m).digest()),
    'SHAKE-128': (0x0b, lambda m: hashlib.shake_128(m).digest(32)),
    'SHAKE-256': (0x0c, lambda m: hashlib.shake_256(m).digest(64)),
}


def pre_hash(ha):
    b, f = HASHES[ha]
    return lambda m: OID + bytes([b]) + f(m)


def exc(e):
    return f"{type(e).__name__}: {e}"


class NoInterface(Exception):
    """The library has no public interface for this (with the category)."""


if package == 'slhdsa':
    import importlib.metadata
    import slhdsa

    NAME = f"SLH-DSA (PyPI) {importlib.metadata.version('SLH-DSA')}"
    PAR = {f"SLH-DSA-{f.upper()}-{t}": getattr(slhdsa, f"{f}_{t}")
           for f in ("sha2", "shake") for t in ("128s", "128f", "192s", "192f", "256s", "256f")}
    _keys = {}

    def secret(j, sk):
        k = (j, sk)
        if k not in _keys:
            _keys.clear()
            _keys[k] = slhdsa.SecretKey.from_digest(sk, PAR[j])
        return _keys[k]

    def keygen(j, a, b, c, sk_exp, pk_exp):
        # Indirect: the constructor recomputes the root from the seeds of the vector.
        par = PAR[j]
        k = slhdsa.SecretKey.from_digest(a + b + c + sk_exp[3 * len(a):], par)
        bad = bytearray(sk_exp)
        bad[-1] ^= 1
        try:
            slhdsa.SecretKey.from_digest(bytes(bad), par)
            raise RuntimeError("negative control: accepted a modified root")
        except slhdsa.SLHDSAKeyException:
            pass
        return k.digest(), k.pubkey.digest()

    def sign(j, itf, ph, ha, sk, msg, ctx, addrnd):
        k = secret(j, sk)
        r = addrnd is not None
        if itf == 'internal':
            return k.sign(msg, r), not r
        if ph == 'preHash':
            return k.sign_hash(msg, r, ctx, pre_hash(ha)), not r
        return k.sign_pure(msg, r, ctx), not r

    def verify(j, itf, ph, ha, pk, msg, ctx, sig):
        p = slhdsa.PublicKey.from_digest(pk, PAR[j])
        if itf == 'internal':
            return p.verify(msg, sig)
        if ph == 'preHash':
            return p.verify_hash(msg, sig, ctx, pre_hash(ha))
        return p.verify_pure(msg, sig, ctx)
elif package == 'pqcrypto':
    # pqcrypto 1.0.0 (backbone-hq): PyO3 wrapper around backbone's Rust crates (SLH-DSA = backbone-sphincs 0.2.x).
    # Interface (introspection of the compiled module and the README): pqcrypto.sign.slh_dsa_<set>.keygen() (system
    # randomness only: keyGen is "no interface"), sign(sk, msg, context=None, hash_algorithm=None) -> signature, always
    # with its own randomness (two signatures of the same message differ: they cannot be compared with the vector,
    # only verified), verify(pk, msg, sig, context=None, hash_algorithm=None) -> None if valid, InvalidSignatureError
    # if not. hash_algorithm = pqcrypto.HashAlgorithm.<Sha224 ... Shake256> for HashSLH-DSA. No internal interface.
    import importlib
    import importlib.metadata
    import pqcrypto

    NAME = f"pqcrypto (PyPI, backbone) {importlib.metadata.version('pqcrypto')}"
    HA = {'SHA2-224': 'Sha224', 'SHA2-256': 'Sha256', 'SHA2-384': 'Sha384', 'SHA2-512': 'Sha512',
          'SHA2-512/224': 'Sha512_224', 'SHA2-512/256': 'Sha512_256', 'SHA3-224': 'Sha3_224', 'SHA3-256': 'Sha3_256',
          'SHA3-384': 'Sha3_384', 'SHA3-512': 'Sha3_512', 'SHAKE-128': 'Shake128', 'SHAKE-256': 'Shake256'}

    def module(j):
        return importlib.import_module("pqcrypto.sign." + j.replace("SLH-DSA-", "slh_dsa_").replace("-", "_").lower())

    def options(ph, ha):
        if ph != 'preHash':
            return {}
        return {'hash_algorithm': getattr(pqcrypto.HashAlgorithm, HA[ha])}

    def keygen(j, a, b, c, sk_exp, pk_exp):
        raise NoInterface("keyGen from seeds")

    def sign(j, itf, ph, ha, sk, msg, ctx, addrnd):
        if itf == 'internal':
            raise NoInterface("internal")
        return module(j).sign(sk, msg, context=ctx, **options(ph, ha)), False

    def verify(j, itf, ph, ha, pk, msg, ctx, sig):
        if itf == 'internal':
            raise NoInterface("internal")
        try:
            module(j).verify(pk, msg, sig, context=ctx, **options(ph, ha))
            return True
        except pqcrypto.InvalidSignatureError:
            return False
else:
    print("Usage: python3 -I slhdsa_py.py <slhdsa|pqcrypto> <file.txt>...")
    sys.exit(2)


def call(f, *a):
    """(value, error, none): an exception from the library is a rejection; NameError/SyntaxError are let through."""
    try:
        return f(*a), None, None
    except NoInterface as s:
        return None, None, str(s)
    except (NameError, SyntaxError):
        raise
    except Exception as e:
        return None, exc(e), None


# ---------- shared part: reading, counting and output (same format as the other languages) ----------
def run(file):
    t0 = time.time()
    c = dict(n=0, passed=0, vr=0, ia=0, diff=0, nv=0, ni=0)
    mode = pset = ""
    fingerprints = []
    with open(file) as fh:
        for line in fh:
            x = line.rstrip("\n").split("|")
            if len(x) < 9:
                continue
            own = x[1].startswith("P")
            mode = "keyGen" if x[0] == "K" else "own" if own else "sigGen" if x[0] == "G" else "sigVer"
            pset, tc = x[2], x[1]
            c["n"] += 1

            def note(kind, com, extra=""):
                print(f"  {kind} [{NAME} · {mode}] tcId={tc} {com}{' — ' + extra if extra else ''}", flush=True)

            def no_iface(cat):
                c["ni"] += 1
                print(f"  no interface [{NAME} · {mode}] {cat}", flush=True)

            h = bytes.fromhex
            if x[0] == "K":
                v, e, s = call(keygen, x[2], h(x[3]), h(x[4]), h(x[5]), h(x[6]), h(x[7]))
                if s:
                    no_iface(s)
                elif e:
                    c["vr"] += 1
                    note("valid rejected", x[8], e)
                elif v[0] == h(x[6]) and v[1] == h(x[7]):
                    c["passed"] += 1
                else:
                    c["diff"] += 1
                    note("KEY DIFFERS", x[8])
            elif x[0] == "G":
                _, _, j, itf, ph, ha, det, exp, sk, pk, ad, msg, ctx, sig, com = x
                M, C, S = h(msg), h(ctx), h(sig)
                v, e, s = call(sign, j, itf, ph, ha, h(sk), M, C, None if det == "1" else h(ad))
                if s:
                    no_iface(s)
                elif e:
                    if exp == "1":
                        c["vr"] += 1
                        note("valid rejected", com, e)
                    else:
                        c["passed"] += 1
                elif exp == "0":
                    c["ia"] += 1
                    note("INVALID ACCEPTED", com, "the signature is the one for (empty ctx, C‖M)" if v[0] == S else "signature differs from the one for (empty ctx, C‖M)")
                elif S and v[1]:
                    if v[0] == S:
                        c["passed"] += 1
                    else:
                        c["diff"] += 1
                        note("SIGNATURE DIFFERS", com)
                else:
                    ok, e2, s2 = call(verify, j, itf, ph, ha, h(pk), M, C, v[0])
                    if ok is True:
                        c["passed"] += 1
                        if not S and v[1]:
                            fingerprints.append(f"{tc}={hashlib.sha256(v[0]).hexdigest()[:16]}")
                        if not v[1]:
                            note("only verified", com, "library's own randomness: cannot be compared with the vector's")
                    else:
                        c["nv"] += 1
                        note("SIGNATURE DOES NOT VERIFY", com, e2 or s2 or "")
            elif x[0] == "V":
                _, _, j, itf, ph, ha, exp, pk, msg, ctx, sig, com = x
                v, e, s = call(verify, j, itf, ph, ha, h(pk), h(msg), h(ctx), h(sig))
                if s:
                    no_iface(s)
                elif e:
                    if exp == "1":
                        c["vr"] += 1
                        note("valid rejected", com, e)
                    else:
                        c["passed"] += 1
                elif v == (exp == "1"):
                    c["passed"] += 1
                elif exp == "1":
                    c["vr"] += 1
                    note("valid rejected", com)
                else:
                    c["ia"] += 1
                    note("INVALID ACCEPTED", com)
    print(f"{NAME} · {mode} · {pset}: {c['n']} vectors | pass {c['passed']} | valid rejected {c['vr']} | "
          f"INVALID ACCEPTED {c['ia']} | different {c['diff']} | signatures not verifying {c['nv']} | "
          f"no interface {c['ni']} | {time.time() - t0:.1f} s", flush=True)
    if fingerprints:
        print(f"# fingerprints {NAME} {pset}: {' '.join(fingerprints)}", flush=True)


for f in files:
    run(f)
