#!/usr/bin/env python3
"""tls13_mldsa_peer.py · minimal hand-written TLS 1.3 for ML-DSA authentication (draft-ietf-tls-mldsa-06, RFC 9881).

An extended copy of ../tls13-mlkem-key-exchange/pure/tls13_peer.py. Changes:
  - the key exchange is always correct (x25519 by default; secp256r1/secp384r1/X25519MLKEM768 possible):
    nothing in the key exchange is altered here, only the AUTHENTICATION;
  - X.509 certificates built here byte by byte (DER) with ML-DSA-44/65/87 keys and signatures and with ECDSA P-256
    (classical control): a self-signed root and a leaf per level, plus altered leaves (NULL parameters in the
    AlgorithmIdentifier, keyUsage without digitalSignature);
  - CertificateVerify with defined defects (below);
  - client side with client authentication (CertificateRequest -> Certificate + CertificateVerify + Finished);
  - handshake records longer than 16384 B split into several (ML-DSA-87 certificates are large).
Plain ML-DSA signatures and signatures with a context: pyca/cryptography (MLDSAxxPrivateKey.sign(data, context)).
HashML-DSA (FIPS 204 Alg. 4, SHA-512): dilithium-py (_sign_internal with M' = 01 || |ctx| || ctx || OID || PH(M)),
because pyca does not provide it. Before a defective signature is sent, the script checks with pyca that it does NOT
verify as pure ML-DSA with an empty context (and that the normal one does). Key schedule, records and messages are
written here. 127.0.0.1 only.

  python tls13_mldsa_peer.py certs <dir>
  python tls13_mldsa_peer.py server --port P --cert leaf65 [--scheme mldsa65] --defect D [--group x25519] --dir <dir>
  python tls13_mldsa_peer.py client --port P --cert leaf65 [--scheme mldsa65] --defect D [--group x25519] --dir <dir>

Defects of the CertificateVerify signature (--defect):
  normal; sig_short (last byte removed); sig_long (+0x00 at the end of the signature); sig_long16 (+16 random bytes
  at the end of the signature; in all of them the length of the signature vector is consistent); ctx (ML-DSA with
  the context "TLS 1.3, server|client CertificateVerify" instead of the empty one); hash (HashML-DSA with SHA-512,
  empty context).
--cert: base name of the leaf certificate in <dir> (leaf44, leaf65, leaf87, leafec and their variants _null_spki,
  _null_sig, _ku). --scheme: the scheme named in the CertificateVerify (default: the one that matches the key of
  the certificate). With another scheme the signature is still made with the key of the certificate: the case of a
  scheme of another ML-DSA level than the key, and its ECDSA control (a P-256 key under ecdsa_secp384r1_sha384).

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import argparse
import datetime
import hashlib
import hmac
import os
import socket
import struct
import time

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519, mlkem, mldsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

T0 = time.monotonic()


def log(*a):
    print("[%8.3f s]" % (time.monotonic() - T0), *a, flush=True)


def u8(n):
    return bytes([n])


def u16(n):
    return struct.pack(">H", n)


def u24(n):
    return struct.pack(">I", n)[1:]


def hexdump(b, limit=None):
    if limit is not None and len(b) > limit:
        return b[:limit].hex(" ") + " ... (%d B)" % len(b)
    return b.hex(" ")


ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
          40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate", 44: "certificate_revoked",
          45: "certificate_expired", 46: "certificate_unknown", 47: "illegal_parameter", 48: "unknown_ca",
          49: "access_denied", 50: "decode_error", 51: "decrypt_error", 70: "protocol_version",
          71: "insufficient_security", 80: "internal_error", 86: "inappropriate_fallback", 90: "user_canceled",
          109: "missing_extension", 110: "unsupported_extension", 112: "unrecognized_name",
          116: "certificate_required", 117: "general_error"}
HS_TYPES = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 8: "EncryptedExtensions",
            11: "Certificate", 13: "CertificateRequest", 15: "CertificateVerify", 20: "Finished", 24: "KeyUpdate"}
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()   # RFC 9846 §4.1.3

# Signature schemes (RFC 9846 §4.3.3; draft-ietf-tls-mldsa-06 Table 1)
SCHEMES = {0x0904: "mldsa44", 0x0905: "mldsa65", 0x0906: "mldsa87", 0x0403: "ecdsa_secp256r1_sha256",
           0x0503: "ecdsa_secp384r1_sha384", 0x0603: "ecdsa_secp521r1_sha512", 0x0807: "ed25519", 0x0808: "ed448",
           0x0804: "rsa_pss_rsae_sha256", 0x0805: "rsa_pss_rsae_sha384", 0x0806: "rsa_pss_rsae_sha512",
           0x0809: "rsa_pss_pss_sha256", 0x080a: "rsa_pss_pss_sha384", 0x080b: "rsa_pss_pss_sha512",
           0x0401: "rsa_pkcs1_sha256", 0x0501: "rsa_pkcs1_sha384", 0x0601: "rsa_pkcs1_sha512",
           0x0201: "rsa_pkcs1_sha1", 0x0203: "ecdsa_sha1"}
BY_SCHEME = {v: k for k, v in SCHEMES.items()}
LEVEL_OF_SCHEME = {0x0904: 44, 0x0905: 65, 0x0906: 87}
SCHEME_OF_LEVEL = {44: 0x0904, 65: 0x0905, 87: 0x0906}
SIG_SIZE = {44: 2420, 65: 3309, 87: 4627}      # FIPS 204 Table 2
PK_SIZE = {44: 1312, 65: 1952, 87: 2592}
PRIV_CLASS = {44: mldsa.MLDSA44PrivateKey, 65: mldsa.MLDSA65PrivateKey, 87: mldsa.MLDSA87PrivateKey}
PUB_CLASS = {44: mldsa.MLDSA44PublicKey, 65: mldsa.MLDSA65PublicKey, 87: mldsa.MLDSA87PublicKey}

# Key exchange groups (the exchange is always correct here)
GROUPS = {
    0x11EC: dict(n="X25519MLKEM768", kem=768, ek=1184, ct=1088, cl="x25519", lcl=32, kem_first=True),
    0x001D: dict(n="x25519", kem=None, cl="x25519", lcl=32),
    0x0017: dict(n="secp256r1", kem=None, cl="p256", lcl=65),
    0x0018: dict(n="secp384r1", kem=None, cl="p384", lcl=97),
}
BY_NAME = {v["n"].lower(): k for k, v in GROUPS.items()}
CURVE = {"p256": ec.SECP256R1(), "p384": ec.SECP384R1()}
assert HRR_RANDOM.hex().upper() == "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"


# ---------------- hand-made DER (X.690) ----------------

def der_len(n):
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, val):
    return bytes([tag]) + der_len(len(val)) + val


def seq(*xs):
    return tlv(0x30, b"".join(xs))


def set_of(*xs):
    return tlv(0x31, b"".join(sorted(xs)))


def oid(s):
    p = [int(x) for x in s.split(".")]
    body = bytes([40 * p[0] + p[1]])
    for n in p[2:]:
        chunk = [n & 0x7F]
        n >>= 7
        while n:
            chunk.append(0x80 | (n & 0x7F))
            n >>= 7
        body += bytes(reversed(chunk))
    return tlv(0x06, body)


def integer(n):
    return tlv(0x02, n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True))


def bit_string(b, unused=0):
    return tlv(0x03, bytes([unused]) + b)


def octet_string(b):
    return tlv(0x04, b)


def utf8(s):
    return tlv(0x0C, s.encode())


def utctime(dt):
    return tlv(0x17, dt.strftime("%y%m%d%H%M%SZ").encode())


def explicit(n, val):         # [n] EXPLICIT (constructed)
    return tlv(0xA0 | n, val)


NULL_PARAMS = b"\x05\x00"
TRUE = b"\x01\x01\xff"
OID_MLDSA = {44: "2.16.840.1.101.3.4.3.17", 65: "2.16.840.1.101.3.4.3.18", 87: "2.16.840.1.101.3.4.3.19"}
OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ECPUB, OID_P256 = "1.2.840.10045.2.1", "1.2.840.10045.3.1.7"
OID_SHA512_DER = bytes.fromhex("0609608648016503040203")    # FIPS 204 Alg. 4 l. 16: 2.16.840.1.101.3.4.2.3


def dn_name(cn):
    return seq(set_of(seq(oid("2.5.4.3"), utf8(cn))))


def extension(oid_s, value, critical=False):
    return seq(oid(oid_s), TRUE if critical else b"", octet_string(value))


# Signing key: ("mldsa", level, 32-byte seed) or ("ec", pyca key)
def sign_cert(key, tbs):
    if key[0] == "mldsa":
        return PRIV_CLASS[key[1]].from_seed_bytes(key[2]).sign(tbs)
    return key[1].sign(tbs, ec.ECDSA(hashes.SHA256()))


def sig_alg(key, null=False):
    o = OID_MLDSA[key[1]] if key[0] == "mldsa" else OID_ECDSA_SHA256
    return seq(oid(o), NULL_PARAMS) if null else seq(oid(o))


def spki(key, null=False):
    if key[0] == "mldsa":
        pk = PRIV_CLASS[key[1]].from_seed_bytes(key[2]).public_key().public_bytes_raw()
        assert len(pk) == PK_SIZE[key[1]]
        alg = seq(oid(OID_MLDSA[key[1]]), NULL_PARAMS) if null else seq(oid(OID_MLDSA[key[1]]))
        return seq(alg, bit_string(pk)), pk
    pk = key[1].public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
    return seq(seq(oid(OID_ECPUB), oid(OID_P256)), bit_string(pk)), pk


KU_SIGN = bit_string(b"\x80", 7)               # digitalSignature (bit 0)
KU_NONREPUDIATION = bit_string(b"\x40", 6)     # nonRepudiation only (bit 1): valid under RFC 9881 §5, useless for TLS
KU_CA = bit_string(b"\x06", 1)                 # keyCertSign (bit 5) + cRLSign (bit 6)


def make_cert(subject, subject_key, issuer, issuer_key, issuer_ski, is_ca, null_spki=False, null_sig=False,
              ku=None):
    now = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    sp, pk = spki(subject_key, null_spki)
    ski = hashlib.sha1(pk).digest()
    exts = [extension("2.5.29.19", seq(TRUE) if is_ca else seq(), True),
            extension("2.5.29.15", ku if ku is not None else (KU_CA if is_ca else KU_SIGN), True),
            extension("2.5.29.14", octet_string(ski))]
    if issuer_ski is not None:
        exts.append(extension("2.5.29.35", seq(tlv(0x80, issuer_ski))))
    if not is_ca:
        exts.append(extension("2.5.29.37", seq(oid("1.3.6.1.5.5.7.3.1"), oid("1.3.6.1.5.5.7.3.2"))))
        exts.append(extension("2.5.29.17", seq(tlv(0x82, b"localhost"), tlv(0x87, bytes([127, 0, 0, 1])))))
    serial = int.from_bytes(os.urandom(16), "big") >> 1
    tbs = seq(explicit(0, integer(2)), integer(serial), sig_alg(issuer_key, null_sig), dn_name(issuer),
              seq(utctime(now - datetime.timedelta(days=1)), utctime(now + datetime.timedelta(days=30))),
              dn_name(subject), sp, explicit(3, seq(*exts)))
    signature = sign_cert(issuer_key, tbs)
    return seq(tbs, sig_alg(issuer_key, null_sig), bit_string(signature)), ski


def pem(der, label):
    import base64
    b = base64.b64encode(der).decode()
    return ("-----BEGIN %s-----\n" % label + "\n".join(b[i:i + 64] for i in range(0, len(b), 64))
            + "\n-----END %s-----\n" % label).encode()


def pkcs8_mldsa(level, seed, fmt):
    """RFC 9881 §6: seed ([0] IMPLICIT), expanded key (OCTET STRING) or both (SEQUENCE)."""
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
    D = {44: ML_DSA_44, 65: ML_DSA_65, 87: ML_DSA_87}[level]
    pk, sk = D.key_derive(seed)
    assert pk == PRIV_CLASS[level].from_seed_bytes(seed).public_key().public_bytes_raw()
    priv = {"seed": tlv(0x80, seed), "expanded": octet_string(sk), "both": seq(octet_string(seed), octet_string(sk))}[fmt]
    return seq(integer(0), seq(oid(OID_MLDSA[level])), octet_string(priv))


def cmd_certs(d):
    os.makedirs(d, exist_ok=True)
    roots = b""
    write = lambda name, data: open(os.path.join(d, name), "wb").write(data)
    for level in (44, 65, 87):
        sr, sl = os.urandom(32), os.urandom(32)
        kr, kl = ("mldsa", level, sr), ("mldsa", level, sl)
        root_name = "Test root ML-DSA-%d" % level
        root, ski_r = make_cert(root_name, kr, root_name, kr, None, True)
        roots += pem(root, "CERTIFICATE")
        write("root%d.pem" % level, pem(root, "CERTIFICATE"))
        write("root%d.seed" % level, sr.hex().encode())
        write("leaf%d.seed" % level, sl.hex().encode())
        for var, kw in (("", {}), ("_null_spki", dict(null_spki=True)), ("_null_sig", dict(null_sig=True)),
                        ("_ku", dict(ku=KU_NONREPUDIATION))):
            c, _ = make_cert("localhost", kl, root_name, kr, ski_r, False, **kw)
            write("leaf%d%s.pem" % (level, var), pem(c, "CERTIFICATE"))
            write("leaf%d%s.der" % (level, var), c)
            if var == "":    # chain leaf + root (for stacks that want one)
                write("chain%d.pem" % level, pem(c, "CERTIFICATE") + pem(root, "CERTIFICATE"))
        for fmt, suffix in (("seed", ""), ("expanded", ".exp"), ("both", ".both")):
            write("leaf%d%s.key.pem" % (level, suffix), pem(pkcs8_mldsa(level, sl, fmt), "PRIVATE KEY"))
    kr = ("ec", ec.generate_private_key(ec.SECP256R1()))
    kl = ("ec", ec.generate_private_key(ec.SECP256R1()))
    root_name = "Test root P-256"
    root, ski_r = make_cert(root_name, kr, root_name, kr, None, True)
    roots += pem(root, "CERTIFICATE")
    write("rootec.pem", pem(root, "CERTIFICATE"))
    for var, kw in (("", {}), ("_null_sig", dict(null_sig=True)), ("_ku", dict(ku=KU_NONREPUDIATION))):
        c, _ = make_cert("localhost", kl, root_name, kr, ski_r, False, **kw)
        write("leafec%s.pem" % var, pem(c, "CERTIFICATE"))
        write("leafec%s.der" % var, c)
        if var == "":
            write("chainec.pem", pem(c, "CERTIFICATE") + pem(root, "CERTIFICATE"))
    write("leafec.key.pem", kl[1].private_bytes(Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                serialization.NoEncryption()))
    write("roots.pem", roots)
    # Checks with pyca: each normal leaf is issued by its root and its signature verifies
    for base in ("44", "65", "87", "ec"):
        r = x509.load_pem_x509_certificate(open(os.path.join(d, "root%s.pem" % base), "rb").read())
        for var in ("", "_ku", "_null_spki", "_null_sig"):
            p = os.path.join(d, "leaf%s%s.pem" % (base, var))
            if not os.path.exists(p):
                continue
            h = open(p, "rb").read()
            try:
                c = x509.load_pem_x509_certificate(h)
                c.verify_directly_issued_by(r)
                print("leaf%s%s: pyca reads it and verifies its signature with the root" % (base, var))
            except Exception as e:
                print("leaf%s%s: pyca: %r" % (base, var, e))
    print("certificates in", d)


# ---------------- primitives ----------------

def kem_pair(level):
    cls = {768: mlkem.MLKEM768PrivateKey, 1024: mlkem.MLKEM1024PrivateKey}[level]
    k = cls.generate()
    return k, k.public_key().public_bytes_raw()


def kem_encaps(level, ek):
    cls = {768: mlkem.MLKEM768PublicKey, 1024: mlkem.MLKEM1024PublicKey}[level]
    return cls.from_public_bytes(ek).encapsulate()


def ecdhe_pair(kind):
    if kind == "x25519":
        k = x25519.X25519PrivateKey.generate()
        return k, k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    k = ec.generate_private_key(CURVE[kind])
    return k, k.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def ecdhe_secret(kind, priv, pub):
    if kind == "x25519":
        return priv.exchange(x25519.X25519PublicKey.from_public_bytes(pub))
    return priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(CURVE[kind], pub))


# ---------------- CertificateVerify signatures ----------------

def load_leaf(d, base):
    """Returns (DER of the leaf, signing key) for the base name leaf44/leaf65/leaf87/leafec[_variant]."""
    der = open(os.path.join(d, base + ".der"), "rb").read()
    stem = base.split("_")[0]
    if stem == "leafec":
        k = serialization.load_pem_private_key(open(os.path.join(d, "leafec.key.pem"), "rb").read(), None)
        return der, ("ec", k)
    level = int(stem[4:])
    seed = bytes.fromhex(open(os.path.join(d, "leaf%d.seed" % level)).read().strip())
    return der, ("mldsa", level, seed)


def hashmldsa_sha512(level, seed, m, ctx=b""):
    """FIPS 204 Alg. 4 (HashML-DSA.Sign) with PH = SHA-512, on top of the dilithium-py core."""
    from dilithium_py.ml_dsa import ML_DSA_44, ML_DSA_65, ML_DSA_87
    D = {44: ML_DSA_44, 65: ML_DSA_65, 87: ML_DSA_87}[level]
    pk, sk = D.key_derive(seed)
    mp = b"\x01" + u8(len(ctx)) + ctx + OID_SHA512_DER + hashlib.sha512(m).digest()
    signature = D._sign_internal(sk, mp, os.urandom(32))
    assert D._verify_internal(pk, mp, signature), "the HashML-DSA signature does not verify as HashML-DSA"
    return signature


def cv_signature(key, scheme, content, defect, role):
    """CertificateVerify signature with the requested defect. Returns (message body, description)."""
    if key[0] == "mldsa":
        level, seed = key[1], key[2]
        priv = PRIV_CLASS[level].from_seed_bytes(seed)
        pub = priv.public_key()
        if defect == "ctx":
            ctxs = ("TLS 1.3, %s CertificateVerify" % role).encode()
            signature = priv.sign(content, ctxs)
            pub.verify(signature, content, ctxs)
            try:
                pub.verify(signature, content)
                raise AssertionError("the signature with a context verifies with the empty context")
            except InvalidSignature:
                pass
            note = "ML-DSA-%d with ctx=%r (%d B): pyca checks that it verifies with that ctx and NOT with the empty ctx" % (
                level, ctxs, len(ctxs))
        elif defect == "hash":
            signature = hashmldsa_sha512(level, seed, content)
            try:
                pub.verify(signature, content)
                raise AssertionError("the HashML-DSA signature verifies as pure ML-DSA")
            except InvalidSignature:
                pass
            note = "HashML-DSA-%d with SHA-512 (dilithium-py; verifies as HashML-DSA, NOT as pure ML-DSA: pyca)" % level
        else:
            signature = priv.sign(content)
            pub.verify(signature, content)
            note = "pure ML-DSA-%d, empty ctx, %d B (pyca: verifies)" % (level, len(signature))
            assert len(signature) == SIG_SIZE[level]
    else:
        h = hashes.SHA384() if scheme == 0x0503 else hashes.SHA256()
        signature = key[1].sign(content, ec.ECDSA(h))
        note = "ECDSA P-256 with %s, %d B" % (h.name, len(signature))
        if defect in ("ctx", "hash"):
            raise ValueError("defect %s is for ML-DSA only" % defect)
    if defect == "sig_short":
        signature = signature[:-1]
    elif defect == "sig_long":
        signature = signature + b"\x00"
    elif defect == "sig_long16":
        signature = signature + os.urandom(16)
    body = u16(scheme) + u16(len(signature)) + signature
    return body, "%s; defect %s; scheme %s (0x%04x); signature vector of %d B" % (
        note, defect, SCHEMES.get(scheme, "?"), scheme, len(signature))


def scheme_of_key(key):
    return SCHEME_OF_LEVEL[key[1]] if key[0] == "mldsa" else 0x0403


def cv_content(role, transcript):
    return b"\x20" * 64 + ("TLS 1.3, %s CertificateVerify" % role).encode() + b"\x00" + hashlib.sha256(transcript).digest()


# ---------------- key schedule (RFC 9846 §7.1, HKDF with SHA-256) ----------------

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand_label(secret, label, context, L):
    lb = b"tls13 " + label
    info = u16(L) + u8(len(lb)) + lb + u8(len(context)) + context
    out, t, i = b"", b"", 1
    while len(out) < L:
        t = hmac.new(secret, t + info + u8(i), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:L]


def derive_secret(secret, label, messages):
    return expand_label(secret, label, hashlib.sha256(messages).digest(), 32)


class KeySchedule:
    def __init__(self, shared):
        zeros = bytes(32)
        early = hkdf_extract(zeros, zeros)
        self.hs = hkdf_extract(derive_secret(early, b"derived", b""), shared)
        self.master = hkdf_extract(derive_secret(self.hs, b"derived", b""), zeros)


def verify_data(base, transcript):
    fk = expand_label(base, b"finished", b"", 32)
    return hmac.new(fk, hashlib.sha256(transcript).digest(), hashlib.sha256).digest()


def message_hash(ch1):
    return b"\xfe" + u24(32) + hashlib.sha256(ch1).digest()


# ---------------- record layer ----------------

class Undecryptable(Exception):
    pass


class AlertReceived(Exception):
    pass


class Channel:
    def __init__(self, s):
        self.s = s
        self.buf = b""
        self.rx = None
        self.rx_alt = None     # alternative keys to decrypt with (e.g. an alert under the handshake key)
        self.tx = None

    @staticmethod
    def _key(secret, name):
        return [AESGCM(expand_label(secret, b"key", b"", 16)), expand_label(secret, b"iv", b"", 12), 0, name]

    def set_rx(self, secret, name="?", alt=None, alt_name="?"):
        self.rx = self._key(secret, name)
        self.rx_alt = self._key(alt, alt_name) if alt is not None else None

    def set_tx(self, secret, name="?"):
        self.tx = self._key(secret, name)

    @staticmethod
    def _nonce(iv, seq):
        return bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))

    def send(self, rtype, data, what="", version=b"\x03\x03"):
        fragments = [data[i:i + 16384] for i in range(0, len(data), 16384)] or [b""]
        for n, fragment in enumerate(fragments):
            if self.tx is None:
                rec = u8(rtype) + version + u16(len(fragment)) + fragment
                log("-> plaintext record type %d, %d B: %s %s" % (rtype, len(fragment), hexdump(rec, 24), what))
            else:
                aead, iv, seq_, _ = self.tx
                inner = fragment + u8(rtype)
                hdr = b"\x17\x03\x03" + u16(len(inner) + 16)
                rec = hdr + aead.encrypt(self._nonce(iv, seq_), inner, hdr)
                self.tx[2] += 1
                log("-> encrypted record (content type %d, %d B%s) %s" % (
                    rtype, len(fragment), ", fragment %d/%d" % (n + 1, len(fragments)) if len(fragments) > 1 else "",
                    what))
            self.s.sendall(rec)

    def read_record(self, deadline):
        while len(self.buf) < 5 or len(self.buf) < 5 + int.from_bytes(self.buf[3:5], "big"):
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            self.s.settimeout(left)
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                raise TimeoutError
            except ConnectionResetError:
                raise EOFError("RST (connection reset)")
            if not d:
                raise EOFError("FIN (the peer closed)")
            log("   recv %d B: %s" % (len(d), hexdump(d, 40)))
            self.buf += d
        n = int.from_bytes(self.buf[3:5], "big")
        rec, self.buf = self.buf[:5 + n], self.buf[5 + n:]
        return rec[0], rec[5:], rec[:5]

    def _decrypt(self, key, frag, hdr):
        aead, iv, seq_, _ = key
        plain = aead.decrypt(self._nonce(iv, seq_), frag, hdr)
        key[2] += 1
        return plain

    def receive(self, deadline):
        while True:
            rtype, frag, hdr = self.read_record(deadline)
            if rtype == 20:
                log("<- change_cipher_spec %s" % hexdump(hdr + frag))
                continue
            if rtype == 23 and self.rx is not None:
                used = self.rx
                try:
                    plain = self._decrypt(self.rx, frag, hdr)
                except Exception:
                    plain = None
                    if self.rx_alt is not None:
                        try:
                            plain = self._decrypt(self.rx_alt, frag, hdr)
                            used = self.rx_alt
                        except Exception:
                            plain = None
                    if plain is None:
                        raise Undecryptable("encrypted record of %d B that does NOT decrypt with our keys: %s"
                                            % (len(frag), hexdump(hdr + frag, 32)))
                plain = plain.rstrip(b"\x00")
                rtype, frag = plain[-1], plain[:-1]
                if rtype == 21:
                    log("<- ENCRYPTED ALERT (record %s, decrypted with key %s): %s = level %d, %s" % (
                        hexdump(hdr), used[3], hexdump(frag), frag[0], ALERTS.get(frag[1], frag[1])))
                    self.last_key = used[3]
                return rtype, frag
            if rtype == 21:
                log("<- PLAINTEXT ALERT: record %s = level %d, %s" % (hexdump(hdr + frag), frag[0],
                                                                     ALERTS.get(frag[1], frag[1])))
                self.last_key = "plaintext"
            return rtype, frag


class Handshake:
    def __init__(self, channel):
        self.c = channel
        self.pending = b""

    def message(self, deadline):
        while True:
            if len(self.pending) >= 4:
                n = int.from_bytes(self.pending[1:4], "big")
                if len(self.pending) >= 4 + n:
                    m, self.pending = self.pending[:4 + n], self.pending[4 + n:]
                    log("<- %s (%d B)" % (HS_TYPES.get(m[0], m[0]), len(m)))
                    return m
            rtype, data = self.c.receive(deadline)
            if rtype == 22:
                self.pending += data
                continue
            if rtype == 21:
                raise AlertReceived("level %d, %s (%s; key %s)" % (data[0], ALERTS.get(data[1], data[1]), hexdump(data),
                                                                   getattr(self.c, "last_key", "?")))
            if rtype == 23:
                raise Undecryptable("application data in the middle of the handshake: %r" % data[:60])
            raise Undecryptable("record of type %d in the middle of the handshake" % rtype)


def extensions(data):
    n = int.from_bytes(data[:2], "big")
    p, end, out = 2, 2 + n, []
    if end != len(data):
        raise ValueError("extension block of %d B, declared %d" % (len(data) - 2, n))
    while p < end:
        t, ln = struct.unpack(">HH", data[p:p + 4])
        out.append((t, data[p + 4:p + 4 + ln]))
        p += 4 + ln
    return out


def list16(d):
    return [int.from_bytes(d[2 + i:4 + i], "big") for i in range(0, int.from_bytes(d[:2], "big"), 2)]


def scheme_names(lst):
    return ",".join(SCHEMES.get(x, "0x%04x" % x) for x in lst)


def parse_ch(m):
    c = m[4:]
    p = 2 + 32
    sid = c[p + 1:p + 1 + c[p]]
    p += 1 + c[p]
    ls = int.from_bytes(c[p:p + 2], "big")
    suites = [int.from_bytes(c[p + 2 + i:p + 4 + i], "big") for i in range(0, ls, 2)]
    p += 2 + ls
    p += 1 + c[p]
    exts = extensions(c[p:])
    r = dict(sid=sid, suites=suites, groups=[], shares={}, sigalgs=None, sigalgs_cert=None)
    for t, d in exts:
        if t == 10:
            r["groups"] = list16(d)
        elif t == 13:
            r["sigalgs"] = list16(d)
        elif t == 50:
            r["sigalgs_cert"] = list16(d)
        elif t == 51:
            q = 2
            while q < len(d):
                g, lk = struct.unpack(">HH", d[q:q + 4])
                r["shares"][g] = d[q + 4:q + 4 + lk]
                q += 4 + lk
    return r


def group_name(g):
    return GROUPS[g]["n"] if g in GROUPS else hex(g)


def certificate_message(der, context=b""):
    entry = u24(len(der)) + der + u16(0)
    body = u8(len(context)) + context + u24(len(entry)) + entry
    return b"\x0b" + u24(len(body)) + body


# ---------------- SERVER (to test clients) ----------------

def server_hello(sid, suite, G, share, hrr=False):
    ks = u16(G) if hrr else u16(G) + u16(len(share)) + share
    exts = u16(43) + u16(2) + b"\x03\x04" + u16(51) + u16(len(ks)) + ks
    rnd = HRR_RANDOM if hrr else os.urandom(32)
    body = b"\x03\x03" + rnd + u8(len(sid)) + sid + u16(suite) + b"\x00" + u16(len(exts)) + exts
    return b"\x02" + u24(len(body)) + body


def server_share(G, ke):
    g = GROUPS[G]
    if g["kem"]:
        ek, clc = ke[:g["ek"]], ke[g["ek"]:]
        ss_kem, ct = kem_encaps(g["kem"], ek)
    else:
        clc, ss_kem, ct = ke, b"", b""
    priv, pub = ecdhe_pair(g["cl"])
    ss_cl = ecdhe_secret(g["cl"], priv, clc)
    return ct + pub, ss_kem + ss_cl


def serve(conn, a, cert_der, key, scheme):
    channel = Channel(conn)
    hs = Handshake(channel)
    G = BY_NAME[a.group.lower()]
    ch = hs.message(time.monotonic() + 10)
    pc = parse_ch(ch)
    log("   ClientHello: supported_groups %s; key_share for %s" % ([group_name(x) for x in pc["groups"]],
                                                                   [group_name(x) for x in pc["shares"]]))
    log("   ClientHello: signature_algorithms = %s" % (scheme_names(pc["sigalgs"]) if pc["sigalgs"] is not None else "ABSENT"))
    log("   ClientHello: signature_algorithms_cert = %s" % (scheme_names(pc["sigalgs_cert"]) if pc["sigalgs_cert"] is not None else "absent"))
    offered = pc["sigalgs"] is not None and scheme in pc["sigalgs"]
    log("   scheme we will use in the CertificateVerify: %s (0x%04x): %s by the client" % (
        SCHEMES.get(scheme, "?"), scheme, "OFFERED" if offered else "NOT offered"))
    suite = 0x1301
    if suite not in pc["suites"]:
        return "the client does not offer TLS_AES_128_GCM_SHA256"
    transcript = ch
    ccs_sent = False
    if G not in pc["shares"]:
        if G not in pc["groups"]:
            return "NOT_APPLICABLE: the client does not offer %s" % group_name(G)
        hrr = server_hello(pc["sid"], suite, G, b"", hrr=True)
        transcript = message_hash(ch) + hrr
        channel.send(22, hrr, "(HelloRetryRequest %s)" % group_name(G))
        channel.send(20, b"\x01", "(change_cipher_spec)")
        ccs_sent = True
        ch2 = hs.message(time.monotonic() + 10)
        transcript += ch2
        pc = parse_ch(ch2)
        if G not in pc["shares"]:
            return "2nd ClientHello without key_share for %s" % group_name(G)
    share, shared = server_share(G, pc["shares"][G])
    sh = server_hello(pc["sid"], suite, G, share)
    transcript += sh
    channel.send(22, sh, "(ServerHello %s)" % group_name(G))
    if not ccs_sent:
        channel.send(20, b"\x01", "(change_cipher_spec)")
    ks = KeySchedule(shared)
    s_hs = derive_secret(ks.hs, b"s hs traffic", transcript)
    c_hs = derive_secret(ks.hs, b"c hs traffic", transcript)
    channel.set_tx(s_hs, "s_hs")
    ee = b"\x08" + u24(2) + u16(0)
    transcript += ee
    cm = certificate_message(cert_der)
    transcript += cm
    body, note = cv_signature(key, scheme, cv_content("server", transcript), a.defect, "server")
    log("   CertificateVerify: %s" % note)
    log("   certificate: %s (%d B)" % (a.cert, len(cert_der)))
    cv = b"\x0f" + u24(len(body)) + body
    transcript += cv
    fin = b"\x14" + u24(32) + verify_data(s_hs, transcript)
    transcript += fin
    channel.send(22, ee + cm + cv + fin, "(EncryptedExtensions, Certificate, CertificateVerify, Finished)")
    c_ap = derive_secret(ks.master, b"c ap traffic", transcript)
    s_ap = derive_secret(ks.master, b"s ap traffic", transcript)
    channel.set_tx(s_ap, "s_ap")
    channel.set_rx(c_hs, "c_hs (client handshake)")
    try:
        m = hs.message(time.monotonic() + a.timeout)
    except AlertReceived as e:
        return "the client ABORTED with alert: %s" % e
    except Undecryptable as e:
        return "the client sent: %s" % e
    except EOFError as e:
        return "the client closed without alert: %s" % e
    except TimeoutError:
        return "the client did not answer in %d s" % a.timeout
    if m[0] == 11:
        return "the client sent a Certificate it was not asked for"
    if m[0] != 20:
        return "unexpected message from the client: %s" % HS_TYPES.get(m[0], m[0])
    if m[4:] != verify_data(c_hs, transcript):
        return "client Finished WRONG"
    log("   client Finished VERIFIED (the client accepted our certificate and our CertificateVerify)")
    channel.set_rx(c_ap, "c_ap")
    channel.send(23, b"hello from tls13_mldsa_peer (test server)\n", "(application data)")
    received = b""
    try:
        end = time.monotonic() + 3
        while True:
            t, d = channel.receive(end)
            if t == 23:
                received += d
                log("<- application data from the client: %r" % d[:80])
            elif t == 21:
                break
    except (TimeoutError, EOFError, Undecryptable) as e:
        log("   end of reading: %r" % e)
    try:
        channel.send(21, b"\x01\x00", "(close_notify)")
    except OSError:
        pass
    return ("HANDSHAKE COMPLETE: the client ACCEPTED the certificate and the CertificateVerify (Finished verified); "
            "received from the client: %r" % received[:60])


def cmd_server(a):
    cert_der, key = load_leaf(a.dir, a.cert)
    scheme = BY_SCHEME[a.scheme] if a.scheme else scheme_of_key(key)
    lst = socket.socket()
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(("127.0.0.1", a.port))
    lst.listen(4)
    lst.settimeout(a.accept_wait)
    print("READY server cert=%s scheme=%s defect=%s group=%s" % (a.cert, SCHEMES[scheme], a.defect, a.group), flush=True)
    for i in range(a.times):
        try:
            conn, _ = lst.accept()
        except socket.timeout:
            print("RESULT [%d] no client in %d s" % (i + 1, a.accept_wait), flush=True)
            break
        try:
            r = serve(conn, a, cert_der, key, scheme)
        except Exception as e:
            r = "ERROR in the test server: %r" % e
        finally:
            conn.close()
        print("RESULT [%d] %s %s %s: %s" % (i + 1, a.cert, SCHEMES[scheme], a.defect, r), flush=True)


# ---------------- CLIENT (to test servers that require client authentication) ----------------

SIGALGS = [0x0904, 0x0905, 0x0906, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0804, 0x0805, 0x0806,
           0x0809, 0x080a, 0x080b, 0x0401, 0x0501, 0x0601]


def client_hello(groups, entries, sid, sigalgs):
    exts = b""
    sni = b"localhost"
    names = b"\x00" + u16(len(sni)) + sni
    exts += u16(0) + u16(len(names) + 2) + u16(len(names)) + names
    exts += u16(43) + u16(3) + b"\x02\x03\x04"
    gl = b"".join(u16(x) for x in groups)
    exts += u16(10) + u16(len(gl) + 2) + u16(len(gl)) + gl
    sl = b"".join(u16(x) for x in sigalgs)
    exts += u16(13) + u16(len(sl) + 2) + u16(len(sl)) + sl
    ks = b"".join(u16(g) + u16(len(k)) + k for g, k in entries)
    exts += u16(51) + u16(len(ks) + 2) + u16(len(ks)) + ks
    suites = u16(0x1301)
    body = (b"\x03\x03" + os.urandom(32) + u8(len(sid)) + sid + u16(len(suites)) + suites + b"\x01\x00"
            + u16(len(exts)) + exts)
    return b"\x01" + u24(len(body)) + body


def verify_server_cv(cert_der, cv, transcript):
    """Smoke test only: checks the signature of the server CertificateVerify with pyca."""
    scheme = int.from_bytes(cv[4:6], "big")
    signature = cv[8:8 + int.from_bytes(cv[6:8], "big")]
    c = x509.load_der_x509_certificate(cert_der)
    pub = c.public_key()
    content = cv_content("server", transcript)
    try:
        if scheme in LEVEL_OF_SCHEME:
            pub.verify(signature, content)
        else:
            pub.verify(signature, content, ec.ECDSA(hashes.SHA384() if scheme == 0x0503 else hashes.SHA256()))
        return "VERIFIES (%s)" % SCHEMES.get(scheme)
    except InvalidSignature:
        return "DOES NOT VERIFY (%s)" % SCHEMES.get(scheme)
    except Exception as e:
        return "verification error: %r" % e


def cmd_client(a):
    G = BY_NAME[a.group.lower()]
    g = GROUPS[G]
    cert_der, key = load_leaf(a.dir, a.cert)
    scheme = BY_SCHEME[a.scheme] if a.scheme else scheme_of_key(key)
    s = socket.create_connection(("127.0.0.1", a.port))
    channel = Channel(s)
    hs = Handshake(channel)
    priv_cl, pub = ecdhe_pair(g["cl"])
    priv_kem, ek = kem_pair(g["kem"]) if g["kem"] else (None, b"")
    sid = os.urandom(32)
    ch = client_hello([G], [(G, ek + pub)], sid, SIGALGS)
    transcript = ch
    channel.send(22, ch, "(ClientHello %s; signature_algorithms %s)" % (group_name(G), scheme_names(SIGALGS)),
                 version=b"\x03\x01")
    try:
        m = hs.message(time.monotonic() + a.timeout)
    except AlertReceived as e:
        print("RESULT %s %s %s: the server aborted after the ClientHello: %s" % (a.cert, SCHEMES[scheme], a.defect, e),
              flush=True)
        return
    except (EOFError, TimeoutError) as e:
        print("RESULT %s %s %s: the server did not answer the ClientHello: %r" % (a.cert, SCHEMES[scheme], a.defect, e),
              flush=True)
        return
    body = m[4:]
    if body[2:34] == HRR_RANDOM:
        print("RESULT: unexpected HelloRetryRequest (try another --group)", flush=True)
        return
    p = 35 + body[34] + 3
    ks_srv = None
    for t, d in extensions(body[p:]):
        if t == 51:
            ks_srv = d[4:4 + int.from_bytes(d[2:4], "big")]
    transcript += m
    if g["kem"]:
        ss_kem = priv_kem.decapsulate(ks_srv[:g["ct"]])
        ss_cl = ecdhe_secret(g["cl"], priv_cl, ks_srv[g["ct"]:])
    else:
        ss_kem, ss_cl = b"", ecdhe_secret(g["cl"], priv_cl, ks_srv)
    ks = KeySchedule(ss_kem + ss_cl)
    s_hs = derive_secret(ks.hs, b"s hs traffic", transcript)
    c_hs = derive_secret(ks.hs, b"c hs traffic", transcript)
    channel.set_rx(s_hs, "s_hs")
    cr = None
    cert_srv, cv_srv = None, None
    try:
        while True:
            m = hs.message(time.monotonic() + a.timeout)
            if m[0] == 13:
                c = m[4:]
                context = c[1:1 + c[0]]
                lst = None
                lst_cert = None
                for t, d in extensions(c[1 + c[0]:]):
                    if t == 13:
                        lst = list16(d)
                    elif t == 50:
                        lst_cert = list16(d)
                cr = dict(context=context, sigalgs=lst, sigalgs_cert=lst_cert)
                log("   CertificateRequest: context %s; signature_algorithms = %s; signature_algorithms_cert = %s" % (
                    hexdump(context) or "empty", scheme_names(lst) if lst else "ABSENT",
                    scheme_names(lst_cert) if lst_cert else "absent"))
            elif m[0] == 11:
                c = m[4:]
                q = 1 + c[0] + 3
                cert_srv = c[q + 3:q + 3 + int.from_bytes(c[q:q + 3], "big")]
            elif m[0] == 15:
                cv_srv = (m, transcript)
            if m[0] == 20:
                if m[4:] != verify_data(s_hs, transcript):
                    print("RESULT: server Finished WRONG", flush=True)
                    return
                log("   server Finished VERIFIED")
                transcript += m
                break
            transcript += m
    except (AlertReceived, EOFError, TimeoutError, Undecryptable) as e:
        print("RESULT %s %s %s: the handshake does not reach the server Finished: %r" % (
            a.cert, SCHEMES[scheme], a.defect, e), flush=True)
        return
    if a.verify_cv and cv_srv and cert_srv:
        log("   (smoke) server CertificateVerify: %s" % verify_server_cv(cert_srv, cv_srv[0], cv_srv[1]))
    c_ap = derive_secret(ks.master, b"c ap traffic", transcript)
    s_ap = derive_secret(ks.master, b"s ap traffic", transcript)
    channel.send(20, b"\x01", "(change_cipher_spec)")
    channel.set_tx(c_hs, "c_hs")
    if cr is None:
        log("   the server did NOT ask for a client certificate (no CertificateRequest)")
        flight = b""
    else:
        offered = cr["sigalgs"] is not None and scheme in cr["sigalgs"]
        log("   scheme of our CertificateVerify: %s (0x%04x): %s in the CertificateRequest" % (
            SCHEMES.get(scheme, "?"), scheme, "OFFERED" if offered else "NOT offered"))
        cm = certificate_message(cert_der, cr["context"])
        transcript += cm
        body_cv, note = cv_signature(key, scheme, cv_content("client", transcript), a.defect, "client")
        log("   CertificateVerify: %s" % note)
        log("   certificate: %s (%d B)" % (a.cert, len(cert_der)))
        cv = b"\x0f" + u24(len(body_cv)) + body_cv
        transcript += cv
        flight = cm + cv
    fin = b"\x14" + u24(32) + verify_data(c_hs, transcript)
    transcript += fin
    channel.send(22, flight + fin, "(Certificate, CertificateVerify, Finished)" if flight else "(Finished)")
    channel.set_tx(c_ap, "c_ap")
    # RFC 9846 §4.5.3: the server's alert after our Finished comes under its application key; if it does not decrypt
    # with that key, the handshake key is tried (and which one worked is logged)
    rx_hs = channel.rx               # s_hs with its sequence number where it stopped
    rx_hs[3] = "s_hs (server handshake)"
    channel.rx = Channel._key(s_ap, "s_ap (server application)")
    channel.rx_alt = rx_hs
    seen = []
    try:
        channel.send(23, b"GET / HTTP/1.0\r\n\r\n", "(application data)")
    except OSError as e:
        seen.append("could not send data: %r" % e)
    end_t = time.monotonic() + a.timeout
    alert, nst, data, final = None, False, False, None
    while True:
        try:
            t, d = channel.receive(end_t)
        except TimeoutError:
            final = "nothing more from the server in %d s" % a.timeout
            break
        except EOFError as e:
            final = "the server closed: %s" % e
            break
        except Undecryptable as e:
            final = "record that does not decrypt: %s" % e
            break
        if t == 21:
            seen.append("alert %s" % ALERTS.get(d[1], d[1]))
            if d[1] != 0:
                alert = "level %d, %s (%s; key %s)" % (d[0], ALERTS.get(d[1], d[1]), hexdump(d),
                                                      getattr(channel, "last_key", "?"))
                break
            continue
        if t == 22:
            seen.append(HS_TYPES.get(d[0], d[0]))
            nst = nst or d[0] == 4
            continue
        if t == 23:
            seen.append("application data %r" % d[:40])
            data = True
    if alert:
        result = "the server ABORTED with alert: " + alert
        if nst or data:
            result += " (after sending NewSessionTicket or data!)"
    elif cr is None:
        result = "NO CertificateRequest (no client certificate sent); handshake complete, data: %s" % data
    elif data:
        result = "the server ACCEPTED the client certificate and CertificateVerify (it answered with application data)"
    elif nst:
        result = "the server ACCEPTED (it sent NewSessionTicket after our Finished, no data); " + final
    else:
        result = "no alert: " + final
    print("RESULT %s %s %s: %s; seen: %s" % (a.cert, SCHEMES[scheme], a.defect, result, ", ".join(seen) or "nothing"),
          flush=True)


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    c = sp.add_parser("certs")
    c.add_argument("dir")
    for cmd_name in ("server", "client"):
        s = sp.add_parser(cmd_name)
        s.add_argument("--port", type=int, required=True)
        s.add_argument("--cert", default="leaf65")
        s.add_argument("--scheme", default="", choices=[""] + sorted(BY_SCHEME))
        s.add_argument("--defect", default="normal",
                       choices=["normal", "sig_short", "sig_long", "sig_long16", "ctx", "hash"])
        s.add_argument("--group", default="x25519")
        s.add_argument("--timeout", type=int, default=8)
        s.add_argument("--dir", required=True)
        if cmd_name == "server":
            s.add_argument("--times", type=int, default=1)
            s.add_argument("--accept-wait", dest="accept_wait", type=int, default=20)
        else:
            s.add_argument("--verify-cv", dest="verify_cv", action="store_true")
    a = ap.parse_args()
    if a.cmd == "certs":
        cmd_certs(a.dir)
    elif a.cmd == "server":
        cmd_server(a)
    else:
        cmd_client(a)


if __name__ == "__main__":
    main()
