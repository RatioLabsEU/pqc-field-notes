#!/usr/bin/env python3
"""tls13_peer.py · minimal hand-written TLS 1.3 peer for pure ML-KEM key exchange (draft-ietf-tls-mlkem-11).

Extends ../recheck/tls13_recheck_peer.py with:
  - the MLKEM512 group (0x0200); if pyca/cryptography has no ML-KEM-512, kyber-py (ML_KEM_512) is used for it only;
  - client side (client_share and the end of the handshake) for groups without a classical part (pure ML-KEM);
  - the client defect coef_last (last coefficient = 3329).
  - ML-KEM-768/1024, X25519, P-256/P-384, AES-GCM and the ECDSA signature: `cryptography` (pyca).
  - Record layer, key schedule (RFC 9846 §7.1), HelloRetryRequest (§4.1.4, message_hash) and messages:
    written here byte by byte.
A single suite (TLS_AES_128_GCM_SHA256) and a self-signed ECDSA P-256 certificate (CertificateVerify 0x0403).
Listens and connects on 127.0.0.1 only.

  python tls13_peer.py cert <dir>                        certificate and key (cert.pem, key.pem)
  python tls13_peer.py server --port P --group G --defect D [--times N] [--pause S] [--accept-wait S] --dir <dir with cert>
  python tls13_peer.py client --port P --group G --defect D [--after-hrr none|valid|same] [--timeout S]

SERVER defects (server share in the ServerHello; our own secret is always the correct one):
  normal; extra_end (correct share + 0x00 at the end); extra_end_random16 (+16 random bytes at the end);
  ct_short / ct_long (ML-KEM ciphertext 1 B short / 1 B long, classical part intact);
  ecdhe_zero (server X25519 = 32 zero bytes); ecdhe_off_curve (P-256/P-384 point with the last byte of Y changed,
  off the curve); ecdhe_06 (valid point in the SEC1 hybrid form 0x06/0x07); ecdhe_short / ecdhe_long (classical
  group: share 1 B short / 1 B long).
CLIENT defects (its share in the ClientHello): normal; extra_end; short (last byte removed);
  coef (coefficient 0 of the ek = 3329, checked here to fail the FIPS 203 §7.2 check);
  coef4095; coef_last (last coefficient = 3329); ecdhe_zero; ecdhe_off_curve; ecdhe_06.
In pure ML-KEM the server share is the ciphertext alone: ct_long = extra_end (correct + 0x00).

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import argparse
import datetime
import hashlib
import hmac
import os
import socket
import struct
import sys
import time

from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519, mlkem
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


def hexs(b, limit=None):
    if limit is not None and len(b) > limit:
        return b[:limit].hex(" ") + " ... (%d B)" % len(b)
    return b.hex(" ")


ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
          40: "handshake_failure", 42: "bad_certificate", 43: "unsupported_certificate", 46: "certificate_unknown",
          47: "illegal_parameter", 48: "unknown_ca", 50: "decode_error", 51: "decrypt_error",
          70: "protocol_version", 71: "insufficient_security", 80: "internal_error", 90: "user_canceled",
          109: "missing_extension", 110: "unsupported_extension", 116: "certificate_required"}
HS_TYPES = {1: "ClientHello", 2: "ServerHello", 4: "NewSessionTicket", 8: "EncryptedExtensions",
            11: "Certificate", 13: "CertificateRequest", 15: "CertificateVerify", 20: "Finished", 24: "KeyUpdate"}
HRR_RANDOM = hashlib.sha256(b"HelloRetryRequest").digest()   # RFC 9846 §4.1.3: SHA-256("HelloRetryRequest")

# Groups: RFC 10024 §4.1-4.2 (order and sizes) and §7 (code points); classical ones from RFC 9846 §4.3.7.
GROUPS = {
    0x11EC: dict(n="X25519MLKEM768", kem=768, ek=1184, ct=1088, cl="x25519", lcl=32, kem_first=True),
    0x11EB: dict(n="SecP256r1MLKEM768", kem=768, ek=1184, ct=1088, cl="p256", lcl=65, kem_first=False),
    0x11ED: dict(n="SecP384r1MLKEM1024", kem=1024, ek=1568, ct=1568, cl="p384", lcl=97, kem_first=False),
    # pure ML-KEM (draft-ietf-tls-mlkem-11 §3 and §4.1): the server share is the ciphertext alone
    0x0200: dict(n="MLKEM512", kem=512, ek=800, ct=768, cl=None, lcl=0, kem_first=True),
    0x0201: dict(n="MLKEM768", kem=768, ek=1184, ct=1088, cl=None, lcl=0, kem_first=True),
    0x0202: dict(n="MLKEM1024", kem=1024, ek=1568, ct=1568, cl=None, lcl=0, kem_first=True),
    0x001D: dict(n="x25519", kem=None, cl="x25519", lcl=32),
    0x0017: dict(n="secp256r1", kem=None, cl="p256", lcl=65),
    0x0018: dict(n="secp384r1", kem=None, cl="p384", lcl=97),
}
BY_NAME = {v["n"].lower(): k for k, v in GROUPS.items()}
CURVE = {"p256": ec.SECP256R1(), "p384": ec.SECP384R1()}
assert HRR_RANDOM.hex().upper() == "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C"


# ---------------- primitives (all from pyca/cryptography) ----------------

class _KyberPy:
    """ML-KEM-512 with kyber-py, only if pyca/cryptography does not have it. Same interface as pyca."""
    def __init__(self):
        from kyber_py.ml_kem import ML_KEM_512
        self.P = ML_KEM_512
        self.ek, self.dk = ML_KEM_512.keygen()

    def decapsulate(self, ct):
        return self.P.decaps(self.dk, ct)


def kem_source(level):
    if level == 512 and not hasattr(mlkem, "MLKEM512PrivateKey"):
        return "kyber-py"
    return "pyca/cryptography"


def kem_pair(level):
    if kem_source(level) == "kyber-py":
        k = _KyberPy()
        return k, k.ek
    cls = {512: getattr(mlkem, "MLKEM512PrivateKey", None), 768: mlkem.MLKEM768PrivateKey,
           1024: mlkem.MLKEM1024PrivateKey}[level]
    k = cls.generate()
    return k, k.public_key().public_bytes_raw()


def kem_encaps(level, ek):
    if kem_source(level) == "kyber-py":
        from kyber_py.ml_kem import ML_KEM_512
        ss, ct = ML_KEM_512.encaps(ek)
    else:
        cls = {512: getattr(mlkem, "MLKEM512PublicKey", None), 768: mlkem.MLKEM768PublicKey,
               1024: mlkem.MLKEM1024PublicKey}[level]
        ss, ct = cls.from_public_bytes(ek).encapsulate()
    assert len(ss) == 32 and len(ct) == {512: 768, 768: 1088, 1024: 1568}[level]
    return ss, ct


def cl_pair(kind):
    if kind == "x25519":
        k = x25519.X25519PrivateKey.generate()
        return k, k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    k = ec.generate_private_key(CURVE[kind])
    return k, k.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def cl_secret(kind, priv, pub):
    if kind == "x25519":
        return priv.exchange(x25519.X25519PublicKey.from_public_bytes(pub))
    return priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(CURVE[kind], pub))


def on_curve(kind, pub):
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(CURVE[kind], pub)
        return True
    except Exception:
        return False


def coef(ek, i):
    j, odd = divmod(i, 2)
    b0, b1, b2 = ek[3 * j], ek[3 * j + 1], ek[3 * j + 2]
    return (b1 >> 4) | (b2 << 4) if odd else b0 | ((b1 & 0x0F) << 8)


def set_coef0(ek, v):
    """Coefficient 0 (low 12 bits of ek[0:2], ByteDecode12 of FIPS 203 Alg. 6) = v."""
    ek = bytearray(ek)
    ek[0] = v & 0xFF
    ek[1] = (ek[1] & 0xF0) | ((v >> 8) & 0x0F)
    return bytes(ek)


def set_coef(ek, i, v):
    """Coefficient i (ByteDecode12 of FIPS 203 Alg. 6) = v."""
    ek = bytearray(ek)
    j, odd = divmod(i, 2)
    if odd:
        ek[3 * j + 1] = (ek[3 * j + 1] & 0x0F) | ((v & 0x0F) << 4)
        ek[3 * j + 2] = (v >> 4) & 0xFF
    else:
        ek[3 * j] = v & 0xFF
        ek[3 * j + 1] = (ek[3 * j + 1] & 0xF0) | ((v >> 8) & 0x0F)
    out = bytes(ek)
    assert coef(out, i) == v
    return out


def passes_fips203_72(ek, level):
    k = {512: 2, 768: 3, 1024: 4}[level]
    return len(ek) == 384 * k + 32 and all(coef(ek, i) < 3329 for i in range(256 * k))


# ---------------- key schedule (RFC 9846 §7.1, HKDF of RFC 5869 with SHA-256) ----------------

def hkdf_extract(salt, ikm):
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def expand_label(secret, label, context, L):
    lab = b"tls13 " + label
    info = u16(L) + u8(len(lab)) + lab + u8(len(context)) + context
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
        self.tx = None

    @staticmethod
    def _keys(secret):
        return [AESGCM(expand_label(secret, b"key", b"", 16)), expand_label(secret, b"iv", b"", 12), 0]

    def set_rx(self, secret):
        self.rx = self._keys(secret)

    def set_tx(self, secret):
        self.tx = self._keys(secret)

    @staticmethod
    def _nonce(iv, seq):
        return bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))

    def send(self, ctype, data, what="", version=b"\x03\x03"):
        if self.tx is None:
            rec = u8(ctype) + version + u16(len(data)) + data
            log("-> plaintext record type %d, %d B: %s %s" % (ctype, len(data), hexs(rec, 24), what))
        else:
            aead, iv, seq = self.tx
            inner = data + u8(ctype)
            hdr = b"\x17\x03\x03" + u16(len(inner) + 16)
            rec = hdr + aead.encrypt(self._nonce(iv, seq), inner, hdr)
            self.tx[2] += 1
            log("-> encrypted record (content type %d, %d B) %s" % (ctype, len(data), what))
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
            log("   recv %d B: %s" % (len(d), hexs(d, 40)))
            self.buf += d
        n = int.from_bytes(self.buf[3:5], "big")
        rec, self.buf = self.buf[:5 + n], self.buf[5 + n:]
        return rec[0], rec[5:], rec[:5]

    def receive(self, deadline):
        while True:
            ctype, frag, hdr = self.read_record(deadline)
            if ctype == 20:
                log("<- change_cipher_spec %s" % hexs(hdr + frag))
                continue
            if ctype == 23 and self.rx is not None:
                aead, iv, seq = self.rx
                try:
                    plain = aead.decrypt(self._nonce(iv, seq), frag, hdr)
                except Exception:
                    raise Undecryptable("an encrypted record of %d B that does NOT decrypt with our keys: %s"
                                        % (len(frag), hexs(hdr + frag, 32)))
                self.rx[2] += 1
                plain = plain.rstrip(b"\x00")
                ctype, frag = plain[-1], plain[:-1]
                if ctype == 21:
                    log("<- ENCRYPTED ALERT (decrypted): %s = level %d, %s" % (hexs(frag), frag[0], ALERTS.get(frag[1], frag[1])))
                return ctype, frag
            if ctype == 21:
                log("<- PLAINTEXT ALERT: record %s = level %d, %s" % (hexs(hdr + frag), frag[0], ALERTS.get(frag[1], frag[1])))
            return ctype, frag


class Handshake:
    def __init__(self, chan):
        self.c = chan
        self.pend = b""

    def message(self, deadline):
        while True:
            if len(self.pend) >= 4:
                n = int.from_bytes(self.pend[1:4], "big")
                if len(self.pend) >= 4 + n:
                    m, self.pend = self.pend[:4 + n], self.pend[4 + n:]
                    log("<- %s (%d B)" % (HS_TYPES.get(m[0], m[0]), len(m)))
                    return m
            ctype, data = self.c.receive(deadline)
            if ctype == 22:
                self.pend += data
                continue
            if ctype == 21:
                raise AlertReceived("level %d, %s (%s)" % (data[0], ALERTS.get(data[1], data[1]), hexs(data)))
            raise Undecryptable("a record of type %d in the middle of the handshake" % ctype)


def extensions(data):
    """List [(type, data)] of an extensions block (with its 2-byte length in front)."""
    n = int.from_bytes(data[:2], "big")
    p, end, out = 2, 2 + n, []
    if end != len(data):
        raise ValueError("extensions block of %d B, declared %d" % (len(data) - 2, n))
    while p < end:
        t, l = struct.unpack(">HH", data[p:p + 4])
        out.append((t, data[p + 4:p + 4 + l]))
        p += 4 + l
    return out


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
    r = dict(sid=sid, suites=suites, groups=[], shares={}, cookie=None)
    for t, d in exts:
        if t == 10:
            r["groups"] = [int.from_bytes(d[2 + i:4 + i], "big") for i in range(0, len(d) - 2, 2)]
        elif t == 51:
            q = 2
            while q < len(d):
                g, lk = struct.unpack(">HH", d[q:q + 4])
                r["shares"][g] = d[q + 4:q + 4 + lk]
                q += 4 + lk
    return r


def name(g):
    return GROUPS[g]["n"] if g in GROUPS else hex(g)


# ---------------- certificate ----------------

def cmd_cert(d):
    os.makedirs(d, exist_ok=True)
    k = ec.generate_private_key(ec.SECP256R1())
    n = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    c = (x509.CertificateBuilder().subject_name(n).issuer_name(n).public_key(k.public_key())
         .serial_number(x509.random_serial_number()).not_valid_before(now - datetime.timedelta(days=1))
         .not_valid_after(now + datetime.timedelta(days=30))
         .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost")]), critical=False)
         .sign(k, hashes.SHA256()))
    open(os.path.join(d, "cert.pem"), "wb").write(c.public_bytes(Encoding.PEM))
    open(os.path.join(d, "key.pem"), "wb").write(k.private_bytes(Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                                 serialization.NoEncryption()))
    print("certificate in", d)


# ---------------- SERVER (to test clients) ----------------

def server_share(G, ke, defect):
    """Returns (bytes of the server share, shared secret that our side uses)."""
    g = GROUPS[G]
    if g["kem"]:
        if len(ke) != g["ek"] + g["lcl"]:
            raise ValueError("client share of %d B (expected %d)" % (len(ke), g["ek"] + g["lcl"]))
        ek, clc = (ke[:g["ek"]], ke[g["ek"]:]) if g["kem_first"] else (ke[g["lcl"]:], ke[:g["lcl"]])
        ss_kem, ct = kem_encaps(g["kem"], ek)
    else:
        clc, ss_kem, ct = ke, b"", b""
    if g["cl"] is None:
        pub, ss_cl = b"", b""
    else:
        priv, pub = cl_pair(g["cl"])
        ss_cl = cl_secret(g["cl"], priv, clc)
    shared = (ss_kem + ss_cl) if g.get("kem_first") else (ss_cl + ss_kem)
    if defect == "ecdhe_zero":
        assert g["cl"] == "x25519"
        pub = bytes(32)
    elif defect == "ecdhe_off_curve":
        pub = pub[:-1] + u8(pub[-1] ^ 1)
        assert not on_curve(g["cl"], pub)
    elif defect == "ecdhe_06":
        y = int.from_bytes(pub[1 + (g["lcl"] - 1) // 2:], "big")
        pub = u8(6 | (y & 1)) + pub[1:]
    elif defect == "ecdhe_short":
        pub = pub[:-1]
    elif defect == "ecdhe_long":
        pub = pub + b"\x00"
    if g["kem"]:
        if defect == "ct_short":
            ct = ct[:-1]
        elif defect == "ct_long":
            ct = ct + b"\x00"
        share = (ct + pub) if g["kem_first"] else (pub + ct)
    else:
        share = pub
    if defect == "extra_end":
        share = share + b"\x00"
    elif defect == "extra_end_random16":     # 16 random extra bytes at the end
        share = share + os.urandom(16)
    return share, shared


def server_hello(sid, suite, G, share, hrr=False):
    if hrr:
        ks = u16(G)
    else:
        ks = u16(G) + u16(len(share)) + share
    ext_ks = u16(51) + u16(len(ks)) + ks
    exts = u16(43) + u16(2) + b"\x03\x04" + ext_ks
    rnd = HRR_RANDOM if hrr else os.urandom(32)
    body = b"\x03\x03" + rnd + u8(len(sid)) + sid + u16(suite) + b"\x00" + u16(len(exts)) + exts
    return b"\x02" + u24(len(body)) + body


def serve(conn, a, cert_der, key):
    chan = Channel(conn)
    hs = Handshake(chan)
    G = BY_NAME[a.group.lower()]
    ch = hs.message(time.monotonic() + 10)
    pc = parse_ch(ch)
    log("   ClientHello: supported_groups %s; key_share for %s" % ([name(x) for x in pc["groups"]],
                                                                  [name(x) for x in pc["shares"]]))
    suite = 0x1301
    if suite not in pc["suites"]:
        return "the client does not offer TLS_AES_128_GCM_SHA256"
    transcript = ch
    ccs_sent = False
    if G not in pc["shares"]:
        if G not in pc["groups"]:
            return "NOT_APPLICABLE: the client does not offer %s" % name(G)
        hrr = server_hello(pc["sid"], suite, G, b"", hrr=True)
        transcript = message_hash(ch) + hrr
        chan.send(22, hrr, "(HelloRetryRequest %s)" % name(G))
        chan.send(20, b"\x01", "(change_cipher_spec)")
        ccs_sent = True
        ch2 = hs.message(time.monotonic() + 10)
        transcript += ch2
        pc = parse_ch(ch2)
        if G not in pc["shares"]:
            return "2nd ClientHello without a key_share for %s" % name(G)
    else:
        transcript = ch
    share, shared = server_share(G, pc["shares"][G], a.defect)
    sh = server_hello(pc["sid"], suite, G, share)
    log("   server share: %d B (correct: %d B), defect %s; start %s ; end %s"
        % (len(share), {0x11EC: 1120, 0x11EB: 1153, 0x11ED: 1665, 0x0200: 768, 0x0201: 1088, 0x0202: 1568, 0x1D: 32, 0x17: 65, 0x18: 97}[G], a.defect,
           share[:8].hex(), share[-40:].hex()))
    transcript += sh
    chan.send(22, sh, "(ServerHello %s)" % name(G))
    if not ccs_sent:
        chan.send(20, b"\x01", "(change_cipher_spec)")
    if a.pause:
        # Pause before the rest of the flight: if the client aborts when it reads the ServerHello, its alert arrives
        # while none of our data is still unread in its socket (if there is, it sends RST on close and the alert is lost).
        pause_end = time.monotonic() + a.pause
        while True:
            try:
                t, frag, hdr = chan.read_record(pause_end)
            except TimeoutError:
                break
            except EOFError as e:
                return "the client closed without alert after the ServerHello: %s" % e
            if t == 20:
                log("<- change_cipher_spec %s" % hexs(hdr + frag))
                continue
            if t == 21:
                log("<- PLAINTEXT ALERT: record %s = level %d, %s" % (hexs(hdr + frag), frag[0], ALERTS.get(frag[1], frag[1])))
                return "the client ABORTED with alert: level %d, %s (%s) [after the ServerHello, before the rest of the flight]" % (
                    frag[0], ALERTS.get(frag[1], frag[1]), hexs(frag))
            chan.buf = hdr + frag + chan.buf
            break
    sched = KeySchedule(shared)
    s_hs = derive_secret(sched.hs, b"s hs traffic", transcript)
    c_hs = derive_secret(sched.hs, b"c hs traffic", transcript)
    chan.set_tx(s_hs)
    ee = b"\x08" + u24(2) + u16(0)
    transcript += ee
    entry = u24(len(cert_der)) + cert_der + u16(0)
    body = u8(0) + u24(len(entry)) + entry
    cm = b"\x0b" + u24(len(body)) + body
    transcript += cm
    signed = b"\x20" * 64 + b"TLS 1.3, server CertificateVerify" + b"\x00" + hashlib.sha256(transcript).digest()
    sig = key.sign(signed, ec.ECDSA(hashes.SHA256()))
    cv = b"\x0f" + u24(4 + len(sig)) + u16(0x0403) + u16(len(sig)) + sig
    transcript += cv
    fin_msg = b"\x14" + u24(32) + verify_data(s_hs, transcript)
    transcript += fin_msg
    chan.send(22, ee + cm + cv + fin_msg, "(EncryptedExtensions, Certificate, CertificateVerify, Finished)")
    c_ap = derive_secret(sched.master, b"c ap traffic", transcript)
    s_ap = derive_secret(sched.master, b"s ap traffic", transcript)
    chan.set_tx(s_ap)
    chan.set_rx(c_hs)
    try:
        m = hs.message(time.monotonic() + a.timeout)
    except AlertReceived as e:
        return "the client ABORTED with alert: %s" % e
    except Undecryptable as e:
        return "the client sent %s: it derived a different secret from ours (it did not accept the share as we read it)" % e
    except EOFError as e:
        return "the client closed without alert: %s" % e
    except TimeoutError:
        return "the client did not answer in %d s" % a.timeout
    if m[0] != 20:
        return "unexpected message from the client: %s" % HS_TYPES.get(m[0], m[0])
    expected = verify_data(c_hs, transcript)
    if m[4:] != expected:
        return "client Finished INCORRECT"
    log("   client Finished VERIFIED (the client verified ours and derived the same secret)")
    chan.set_rx(c_ap)
    chan.send(23, b"hello from tls13_peer (test server)\n", "(application data)")
    received = b""
    try:
        read_end = time.monotonic() + 4
        while True:
            t, d = chan.receive(read_end)
            if t == 23:
                received += d
                log("<- application data from the client: %r" % d[:80])
            elif t == 21:
                break
            elif t == 22:
                log("<- handshake message after the handshake: %s" % HS_TYPES.get(d[0], d[0]))
    except (TimeoutError, EOFError, Undecryptable) as e:
        log("   end of reading: %r" % e)
    try:
        chan.send(21, b"\x01\x00", "(close_notify)")
    except OSError:
        pass
    return ("HANDSHAKE COMPLETE: client Finished verified, application data sent; received from the client: %r"
            % received[:60])


def cmd_server(a):
    cert_pem = open(os.path.join(a.dir, "cert.pem"), "rb").read()
    cert_der = x509.load_pem_x509_certificate(cert_pem).public_bytes(Encoding.DER)
    key = serialization.load_pem_private_key(open(os.path.join(a.dir, "key.pem"), "rb").read(), None)
    lst = socket.socket()
    lst.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    lst.bind(("127.0.0.1", a.port))
    lst.listen(4)
    lst.settimeout(a.accept_wait)
    print("READY server %s defect=%s" % (a.group, a.defect), flush=True)
    for i in range(a.times):
        try:
            conn, _ = lst.accept()
        except socket.timeout:
            print("RESULT [%d] no client in %d s" % (i + 1, a.accept_wait), flush=True)
            break
        try:
            r = serve(conn, a, cert_der, key)
        except Exception as e:
            r = "ERROR in the test server: %r" % e
        finally:
            conn.close()
        print("RESULT [%d] %s %s: %s" % (i + 1, a.group, a.defect, r), flush=True)


# ---------------- CLIENT (to test servers) ----------------

SIGALGS = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601]


def client_hello(groups, entries, sid, cookie=None):
    exts = b""
    sni = b"localhost"
    lst = b"\x00" + u16(len(sni)) + sni
    exts += u16(0) + u16(len(lst) + 2) + u16(len(lst)) + lst
    exts += u16(43) + u16(3) + b"\x02\x03\x04"
    gl = b"".join(u16(x) for x in groups)
    exts += u16(10) + u16(len(gl) + 2) + u16(len(gl)) + gl
    fl = b"".join(u16(x) for x in SIGALGS)
    exts += u16(13) + u16(len(fl) + 2) + u16(len(fl)) + fl
    if cookie is not None:
        exts += u16(44) + u16(len(cookie) + 2) + u16(len(cookie)) + cookie
    ks = b"".join(u16(g) + u16(len(k)) + k for g, k in entries)
    exts += u16(51) + u16(len(ks) + 2) + u16(len(ks)) + ks
    suites = u16(0x1301)
    body = (b"\x03\x03" + os.urandom(32) + u8(len(sid)) + sid + u16(len(suites)) + suites + b"\x01\x00"
            + u16(len(exts)) + exts)
    return b"\x01" + u24(len(body)) + body


def client_share(G, defect):
    g = GROUPS[G]
    priv_cl, pub = cl_pair(g["cl"]) if g["cl"] else (None, b"")
    priv_kem, ek = kem_pair(g["kem"]) if g["kem"] else (None, b"")
    if g["kem"]:
        assert passes_fips203_72(ek, g["kem"])
    if defect in ("coef", "coef4095"):
        ek = set_coef0(ek, 3329 if defect == "coef" else 4095)
        assert not passes_fips203_72(ek, g["kem"])
    elif defect == "coef_last":
        k = {512: 2, 768: 3, 1024: 4}[g["kem"]]
        ek = set_coef(ek, 256 * k - 1, 3329)
        assert not passes_fips203_72(ek, g["kem"])
    elif defect == "ecdhe_zero":
        pub = bytes(32)
    elif defect == "ecdhe_off_curve":
        pub = pub[:-1] + u8(pub[-1] ^ 1)
        assert not on_curve(g["cl"], pub)
    elif defect == "ecdhe_06":
        y = int.from_bytes(pub[1 + (g["lcl"] - 1) // 2:], "big")
        pub = u8(6 | (y & 1)) + pub[1:]
    if g["kem"]:
        share = (ek + pub) if g["kem_first"] else (pub + ek)
    else:
        share = pub
    if defect == "extra_end":
        share += b"\x00"
    elif defect == "short":
        share = share[:-1]
    return share, dict(priv_cl=priv_cl, priv_kem=priv_kem)


def observe(chan, wait_s):
    """Reads and logs whatever arrives until EOF or timeout (to see whether the server sends an alert and when it
    closes)."""
    end = time.monotonic() + wait_s
    seen = []
    while True:
        try:
            t, frag, hdr = chan.read_record(end)
            if t == 21:
                log("<- PLAINTEXT ALERT: %s = level %d, %s" % (hexs(hdr + frag), frag[0], ALERTS.get(frag[1], frag[1])))
                seen.append("plaintext alert %s = %s at %.1f s" % (hexs(hdr + frag), ALERTS.get(frag[1], frag[1]), time.monotonic() - T0))
            else:
                log("<- record type %d, %d B: %s" % (t, len(frag), hexs(hdr + frag, 24)))
                seen.append("record type %d (%d B) at %.1f s" % (t, len(frag), time.monotonic() - T0))
        except TimeoutError:
            log("   the server did NOT close the connection within the timeout; we close it")
            seen.append("no close from the server within the timeout (%.1f s)" % (time.monotonic() - T0))
            break
        except EOFError as e:
            log("   %s" % e)
            seen.append("server closed at %.1f s (%s)" % (time.monotonic() - T0, e))
            break
    return seen


def cmd_client(a):
    G = BY_NAME[a.group.lower()]
    g = GROUPS[G]
    s = socket.create_connection(("127.0.0.1", a.port))
    chan = Channel(s)
    hs = Handshake(chan)
    share, sec = client_share(G, a.defect)
    log("   client share %s: %d B (correct %d), defect %s" % (name(G), len(share),
                                                             (g["ek"] if g["kem"] else 0) + g["lcl"], a.defect))
    sid = os.urandom(32)
    ch = client_hello([G], [(G, share)], sid)
    transcript = ch
    chan.send(22, ch, "(ClientHello %s)" % name(G), version=b"\x03\x01")
    try:
        m = hs.message(time.monotonic() + a.timeout)
    except AlertReceived as e:
        print("RESULT %s %s: the server aborted with an alert in plaintext: %s" % (a.group, a.defect, e), flush=True)
        return
    except EOFError as e:
        print("RESULT %s %s: the server closed without alert: %s (at %.1f s)" % (a.group, a.defect, e, time.monotonic() - T0), flush=True)
        return
    except TimeoutError:
        log("   nothing from the server in %d s" % a.timeout)
        print("RESULT %s %s: the server did not answer anything in %d s (neither alert nor close)"
              % (a.group, a.defect, a.timeout), flush=True)
        return
    if m[0] != 2:
        print("RESULT: unexpected message %s" % HS_TYPES.get(m[0], m[0]), flush=True)
        return
    body = m[4:]
    is_hrr = body[2:34] == HRR_RANDOM
    p = 34
    p += 1 + body[p]
    p += 3
    sel, ks_srv, cookie = None, None, None
    for t, d in extensions(body[p:]):
        if t == 51:
            sel = int.from_bytes(d[:2], "big")
            if not is_hrr:
                ks_srv = d[4:4 + int.from_bytes(d[2:4], "big")]
        elif t == 44:
            cookie = d[2:]
    if is_hrr:
        log("   HelloRetryRequest for group %s (the ClientHello already carried a key_share for %s)" % (name(sel), name(G)))
        if a.after_hrr == "none":
            seen = observe(chan, 5)
            print("RESULT %s %s: HelloRetryRequest(%s) instead of aborting; then: %s"
                  % (a.group, a.defect, name(sel), "; ".join(seen)), flush=True)
            return
        defect2 = a.defect if a.after_hrr == "same" else "normal"
        share, sec = client_share(sel, defect2)
        ch2 = client_hello([G], [(sel, share)], sid, cookie)
        transcript = message_hash(ch) + m + ch2
        chan.send(22, ch2, "(2nd ClientHello, share %s)" % defect2)
        try:
            m = hs.message(time.monotonic() + a.timeout)
        except (AlertReceived, EOFError, TimeoutError) as e:
            print("RESULT %s %s: HRR(%s) and after the 2nd ClientHello (%s): %r" % (a.group, a.defect, name(sel), defect2, e), flush=True)
            return
        body = m[4:]
        p = 35 + body[34] + 3
        for t, d in extensions(body[p:]):
            if t == 51:
                sel = int.from_bytes(d[:2], "big")
                ks_srv = d[4:4 + int.from_bytes(d[2:4], "big")]
        a.defect = a.defect + "->HRR->" + defect2
    else:
        transcript = ch
    transcript += m
    log("   ServerHello %s, server share %d B" % (name(sel), len(ks_srv)))
    if a.defect.split("->")[-1] not in ("normal", "ecdhe_06"):
        seen = observe(chan, a.timeout)
        print("RESULT %s %s: ServerHello(%s) instead of aborting; then: %s" % (a.group, a.defect, name(sel), "; ".join(seen)), flush=True)
        return
    # complete handshake
    gs = GROUPS[sel]
    if gs["kem"]:
        ct, pub = (ks_srv[:gs["ct"]], ks_srv[gs["ct"]:]) if gs["kem_first"] else (ks_srv[gs["lcl"]:], ks_srv[:gs["lcl"]])
        ss_kem = sec["priv_kem"].decapsulate(ct)
    else:
        pub, ss_kem = ks_srv, b""
    ss_cl = cl_secret(gs["cl"], sec["priv_cl"], pub) if gs["cl"] else b""
    shared = (ss_kem + ss_cl) if gs.get("kem_first") else (ss_cl + ss_kem)
    sched = KeySchedule(shared)
    s_hs = derive_secret(sched.hs, b"s hs traffic", transcript)
    c_hs = derive_secret(sched.hs, b"c hs traffic", transcript)
    chan.set_rx(s_hs)
    try:
        while True:
            m = hs.message(time.monotonic() + a.timeout)
            if m[0] == 20:
                if m[4:] != verify_data(s_hs, transcript):
                    print("RESULT: server Finished INCORRECT", flush=True)
                    return
                log("   server Finished VERIFIED")
                transcript += m
                break
            transcript += m
    except (AlertReceived, EOFError, TimeoutError, Undecryptable) as e:
        print("RESULT %s %s: the handshake does not complete: %r" % (a.group, a.defect, e), flush=True)
        return
    c_ap = derive_secret(sched.master, b"c ap traffic", transcript)
    s_ap = derive_secret(sched.master, b"s ap traffic", transcript)
    chan.send(20, b"\x01", "(change_cipher_spec)")
    chan.set_tx(c_hs)
    chan.send(22, b"\x14" + u24(32) + verify_data(c_hs, transcript), "(Finished)")
    chan.set_tx(c_ap)
    chan.set_rx(s_ap)
    chan.send(23, b"GET / HTTP/1.0\r\n\r\n", "(application data)")
    received = b""
    try:
        end = time.monotonic() + 5
        while True:
            t, d = chan.receive(end)
            if t == 23:
                received += d
            elif t == 21:
                break
    except (TimeoutError, EOFError, Undecryptable) as e:
        log("   end of reading: %r" % e)
    print("RESULT %s %s: HANDSHAKE COMPLETE (server Finished verified, our Finished accepted); "
          "data received: %r" % (a.group, a.defect, received[:80]), flush=True)


def main():
    ap = argparse.ArgumentParser()
    sp = ap.add_subparsers(dest="cmd", required=True)
    c = sp.add_parser("cert")
    c.add_argument("dir")
    s = sp.add_parser("server")
    s.add_argument("--port", type=int, required=True)
    s.add_argument("--group", required=True)
    s.add_argument("--defect", default="normal")
    s.add_argument("--times", type=int, default=1)
    s.add_argument("--timeout", type=int, default=10)
    s.add_argument("--pause", type=float, default=0.0)
    s.add_argument("--accept-wait", dest="accept_wait", type=int, default=60,
                   help="seconds to wait for a client to connect")
    s.add_argument("--dir", required=True)
    k = sp.add_parser("client")
    k.add_argument("--port", type=int, required=True)
    k.add_argument("--group", required=True)
    k.add_argument("--defect", default="normal")
    k.add_argument("--after-hrr", dest="after_hrr", default="none", choices=["none", "valid", "same"])
    k.add_argument("--timeout", type=int, default=10)
    a = ap.parse_args()
    if a.cmd == "cert":
        cmd_cert(a.dir)
    elif a.cmd == "server":
        cmd_server(a)
    else:
        cmd_client(a)


if __name__ == "__main__":
    main()
