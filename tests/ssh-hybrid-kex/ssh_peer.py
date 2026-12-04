#!/usr/bin/env python3
"""ssh_peer.py · hand-written SSH test peer for the hybrid post-quantum key exchange.

It only does what comes before encryption: version exchange, KEXINIT, the key exchange messages (30/31), the
exchange hash H, the host key signature and NEWKEYS. It encrypts nothing: what is observed is whether the other side
aborts (and with which message) or goes on to NEWKEYS. It only listens on and connects to 127.0.0.1.

Standards: RFC 4253 (transport), RFC 5656 §4 (ECDH), RFC 8731 §3 (curve25519), RFC 9941 (sntrup761x25519-sha512),
RFC 10042 (mlkem768x25519-sha256, mlkem768nistp256-sha256, mlkem1024nistp384-sha384), FIPS 203 §7.2.
Primitives: ML-KEM, X25519, P-256/P-384, Ed25519 and ECDSA from pyca/cryptography; sntrup761 from liboqs (ctypes).

  python ssh_peer.py server --port P --method M --defect D [--count N] [--timeout S]
  python ssh_peer.py client --port P --method M --defect D [--timeout S]
  python ssh_peer.py selftest

Defects of the test SERVER (the S_REPLY / Q_S that the client under test receives; our own secret is the correct one):
  normal; pq_short (ciphertext 1 B short); pq_long (ciphertext 1 B long: 0x00 between the two halves); trailing
  (correct reply + 0x00 at the end); cl_zero (X25519 = 32 zero bytes); cl_offcurve (P-256/P-384 point with Y changed,
  off the curve); cl_compressed (valid point in compressed form 0x02/0x03);
  classical methods: cl_short (Q_S without its last byte), cl_long (Q_S + 0x00), cl_zero, cl_offcurve, cl_compressed.
Defects of the test CLIENT (the C_INIT / Q_C that the server under test receives):
  normal; pq_short (encapsulation key 1 B short); pq_long (0x00 between the two halves); trailing
  (correct C_INIT + 0x00 at the end); coef3329 / coef4095 (coefficient 0 of the ML-KEM key = 3329 / 4095; this script
  checks that the key fails the check of FIPS 203 §7.2); cl_zero; cl_offcurve; cl_compressed; classical as above.

Last line of each conversation: "RESULT: ..." (ACCEPTS_NEWKEYS, SENDS_REPLY, DISCONNECT reason=..., CLOSES_WITHOUT_MESSAGE,
NO_RESPONSE, NOT_NEGOTIATED, OWN_ERROR).

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import argparse
import ctypes
import hashlib
import os
import socket
import struct
import sys
import threading
import time

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, mlkem, padding, rsa, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature, encode_dss_signature
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

T0 = time.monotonic()
OWN_VERSION = b"SSH-2.0-HybridKexPeer_1.0"


def log(*a):
    print("[%8.3f s]" % (time.monotonic() - T0), *a, flush=True)


def u32(n):
    return struct.pack(">I", n)


def sshstr(b):
    return u32(len(b)) + b


def mpint(n):
    if n == 0:
        return u32(0)
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return sshstr(b)


def hexa(b, limit=None):
    if limit is not None and len(b) > limit:
        return b[:limit].hex(" ") + " ... (%d B)" % len(b)
    return b.hex(" ")


class Reader:
    def __init__(self, b):
        self.b, self.i = b, 0

    def byte(self):
        self.i += 1
        if self.i > len(self.b):
            raise ValueError("short message")
        return self.b[self.i - 1]

    def u32(self):
        v = struct.unpack(">I", self.b[self.i:self.i + 4])[0]
        self.i += 4
        return v

    def str(self):
        n = self.u32()
        if self.i + n > len(self.b):
            raise ValueError("string longer than the message")
        v = self.b[self.i:self.i + n]
        self.i += n
        return v

    def rest(self):
        return self.b[self.i:]


# RFC 4250 §4.2.2 / RFC 4253 §11.1
REASONS = {1: "HOST_NOT_ALLOWED_TO_CONNECT", 2: "PROTOCOL_ERROR", 3: "KEY_EXCHANGE_FAILED", 4: "RESERVED",
           5: "MAC_ERROR", 6: "COMPRESSION_ERROR", 7: "SERVICE_NOT_AVAILABLE", 8: "PROTOCOL_VERSION_NOT_SUPPORTED",
           9: "HOST_KEY_NOT_VERIFIABLE", 10: "CONNECTION_LOST", 11: "BY_APPLICATION", 12: "TOO_MANY_CONNECTIONS",
           13: "AUTH_CANCELLED_BY_USER", 14: "NO_MORE_AUTH_METHODS_AVAILABLE", 15: "ILLEGAL_USER_NAME"}
MESSAGES = {1: "DISCONNECT", 2: "IGNORE", 3: "UNIMPLEMENTED", 4: "DEBUG", 5: "SERVICE_REQUEST", 7: "EXT_INFO",
            20: "KEXINIT", 21: "NEWKEYS", 30: "KEX_ECDH_INIT/KEX_HYBRID_INIT", 31: "KEX_ECDH_REPLY/KEX_HYBRID_REPLY"}

# ---------------- methods ----------------
# pq: sizes (public key, ciphertext). RFC 10042 §2.3, FIPS 203 Table 3; RFC 9941 §3.
PQ = {"mlkem768": (1184, 1088), "mlkem1024": (1568, 1568), "sntrup761": (1158, 1039)}
CL_LEN = {"x25519": 32, "p256": 65, "p384": 97}
CURVE = {"p256": ec.SECP256R1(), "p384": ec.SECP384R1()}
METHODS = {
    "mlkem768x25519-sha256": dict(pq="mlkem768", cl="x25519", h=hashlib.sha256),
    "mlkem768nistp256-sha256": dict(pq="mlkem768", cl="p256", h=hashlib.sha256),
    "mlkem1024nistp384-sha384": dict(pq="mlkem1024", cl="p384", h=hashlib.sha384),
    "sntrup761x25519-sha512": dict(pq="sntrup761", cl="x25519", h=hashlib.sha512),
    "sntrup761x25519-sha512@openssh.com": dict(pq="sntrup761", cl="x25519", h=hashlib.sha512),
    "curve25519-sha256": dict(pq=None, cl="x25519", h=hashlib.sha256),
    "curve25519-sha256@libssh.org": dict(pq=None, cl="x25519", h=hashlib.sha256),
    "ecdh-sha2-nistp256": dict(pq=None, cl="p256", h=hashlib.sha256),
    "ecdh-sha2-nistp384": dict(pq=None, cl="p384", h=hashlib.sha384),
}
CIPHERS = ["aes128-ctr", "aes256-ctr", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com",
           "chacha20-poly1305@openssh.com", "aes192-ctr"]
MACS = ["hmac-sha2-256", "hmac-sha2-512", "hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com",
        "hmac-sha1"]


class OQS:
    """sntrup761 from liboqs through ctypes (only for sntrup761x25519-sha512)."""
    _instance = None

    def __init__(self):
        path = os.environ.get("LIBOQS_SO", "/tmp/d_ssh/inst/liboqs/lib/liboqs.so")
        self.lib = ctypes.CDLL(path)
        if hasattr(self.lib, "OQS_init"):
            self.lib.OQS_init()
        self.lib.OQS_KEM_new.restype = ctypes.c_void_p
        self.lib.OQS_KEM_new.argtypes = [ctypes.c_char_p]
        for f, n in (("OQS_KEM_keypair", 2), ("OQS_KEM_encaps", 3), ("OQS_KEM_decaps", 3)):
            getattr(self.lib, f).argtypes = [ctypes.c_void_p] + [ctypes.c_char_p] * n
            getattr(self.lib, f).restype = ctypes.c_int
        self.kem = self.lib.OQS_KEM_new(b"sntrup761")
        if not self.kem:
            raise RuntimeError("liboqs without sntrup761")

    @classmethod
    def get(cls):
        if cls._instance is None:
            cls._instance = OQS()
        return cls._instance

    def keypair(self):
        pk, sk = ctypes.create_string_buffer(1158), ctypes.create_string_buffer(1763)
        assert self.lib.OQS_KEM_keypair(self.kem, pk, sk) == 0
        return sk.raw, pk.raw

    def encaps(self, pk):
        assert len(pk) == 1158
        ct, ss = ctypes.create_string_buffer(1039), ctypes.create_string_buffer(32)
        assert self.lib.OQS_KEM_encaps(self.kem, ct, ss, pk) == 0
        return ss.raw, ct.raw

    def decaps(self, sk, ct):
        assert len(ct) == 1039
        ss = ctypes.create_string_buffer(32)
        assert self.lib.OQS_KEM_decaps(self.kem, ss, ct, sk) == 0
        return ss.raw


def pq_keypair(pq):
    if pq == "sntrup761":
        return OQS.get().keypair()
    k = (mlkem.MLKEM768PrivateKey if pq == "mlkem768" else mlkem.MLKEM1024PrivateKey).generate()
    return k, k.public_key().public_bytes_raw()


def pq_encaps(pq, ek):
    if pq == "sntrup761":
        return OQS.get().encaps(ek)
    pub = (mlkem.MLKEM768PublicKey if pq == "mlkem768" else mlkem.MLKEM1024PublicKey).from_public_bytes(ek)
    ss, ct = pub.encapsulate()
    return ss, ct


def pq_decaps(pq, priv, ct):
    if pq == "sntrup761":
        return OQS.get().decaps(priv, ct)
    return priv.decapsulate(ct)


def cl_keypair(cl):
    if cl == "x25519":
        k = x25519.X25519PrivateKey.generate()
        return k, k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    k = ec.generate_private_key(CURVE[cl])
    return k, k.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)


def cl_secret(cl, priv, pub):
    """Classical secret as fixed-length bytes (X25519: the 32 output bytes; NIST: the x coordinate)."""
    if cl == "x25519":
        return priv.exchange(x25519.X25519PublicKey.from_public_bytes(pub))
    return priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(CURVE[cl], pub))


def on_curve(cl, pub):
    try:
        ec.EllipticCurvePublicKey.from_encoded_point(CURVE[cl], pub)
        return True
    except Exception:
        return False


def off_curve_point(cl, pub):
    """The same point with the last byte of Y changed until it is no longer on the curve."""
    for d in range(1, 256):
        q = pub[:-1] + bytes([(pub[-1] + d) % 256])
        if not on_curve(cl, q):
            return q
    raise RuntimeError("no point off the curve was found")


def compressed(cl, priv):
    return priv.public_key().public_bytes(Encoding.X962, PublicFormat.CompressedPoint)


def coef(ek, i):
    j, odd = divmod(i, 2)
    b0, b1, b2 = ek[3 * j], ek[3 * j + 1], ek[3 * j + 2]
    return (b1 >> 4) | (b2 << 4) if odd else b0 | ((b1 & 0x0F) << 8)


def set_coef0(ek, v):
    """Coefficient 0 (the low 12 bits of ek[0:2], ByteDecode12 of FIPS 203 Alg. 6) = v."""
    ek = bytearray(ek)
    ek[0] = v & 0xFF
    ek[1] = (ek[1] & 0xF0) | ((v >> 8) & 0x0F)
    return bytes(ek)


def passes_fips203_72(ek, pq):
    k = 3 if pq == "mlkem768" else 4
    return len(ek) == 384 * k + 32 and all(coef(ek, i) < 3329 for i in range(256 * k))


def k_for_h(method, k_pq, k_cl):
    """Encoding of K inside H. Hybrid methods: string(HASH(K_PQ || K_CL)) (RFC 10042 §2.4-2.5, RFC 9941 §3);
    classical methods: mpint of the secret read as an unsigned big-endian integer (RFC 5656 §4, RFC 8731 §3.1)."""
    m = METHODS[method]
    if m["pq"] is None:
        return mpint(int.from_bytes(k_cl, "big"))
    return sshstr(m["h"](k_pq + k_cl).digest())


def exchange_hash(method, v_c, v_s, i_c, i_s, k_s, q_c, q_s, k_encoded):
    data = sshstr(v_c) + sshstr(v_s) + sshstr(i_c) + sshstr(i_s) + sshstr(k_s) + sshstr(q_c) + sshstr(q_s) + k_encoded
    return METHODS[method]["h"](data).digest()


# ---------------- host keys ----------------

class HostKey:
    def __init__(self, alg):
        self.alg = alg
        if alg == "ssh-ed25519":
            self.k = ed25519.Ed25519PrivateKey.generate()
            self.blob = sshstr(b"ssh-ed25519") + sshstr(self.k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
        else:
            self.k = ec.generate_private_key(ec.SECP256R1())
            q = self.k.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
            self.blob = sshstr(b"ecdsa-sha2-nistp256") + sshstr(b"nistp256") + sshstr(q)

    def sign(self, h):
        if self.alg == "ssh-ed25519":
            return sshstr(b"ssh-ed25519") + sshstr(self.k.sign(h))
        r, s = decode_dss_signature(self.k.sign(h, ec.ECDSA(hashes.SHA256())))
        return sshstr(b"ecdsa-sha2-nistp256") + sshstr(mpint(r) + mpint(s))


def verify_signature(k_s, signature, h):
    """Returns (type, True/False). Supports ssh-ed25519, ecdsa-sha2-nistp256/384 and rsa-sha2-256/512."""
    rk, rf = Reader(k_s), Reader(signature)
    tk, tf = rk.str(), rf.str()
    sig = rf.str()
    try:
        if tk == b"ssh-ed25519":
            ed25519.Ed25519PublicKey.from_public_bytes(rk.str()).verify(sig, h)
        elif tk.startswith(b"ecdsa-sha2-nistp"):
            curve = {b"nistp256": (ec.SECP256R1(), hashes.SHA256()), b"nistp384": (ec.SECP384R1(), hashes.SHA384()),
                     b"nistp521": (ec.SECP521R1(), hashes.SHA512())}[rk.str()]
            pub = ec.EllipticCurvePublicKey.from_encoded_point(curve[0], rk.str())
            rs = Reader(sig)
            r, s = int.from_bytes(rs.str(), "big"), int.from_bytes(rs.str(), "big")
            pub.verify(encode_dss_signature(r, s), h, ec.ECDSA(curve[1]))
        elif tk == b"ssh-rsa":
            e, n = int.from_bytes(rk.str(), "big"), int.from_bytes(rk.str(), "big")
            hh = {b"rsa-sha2-256": hashes.SHA256(), b"rsa-sha2-512": hashes.SHA512(), b"ssh-rsa": hashes.SHA1()}[tf]
            rsa.RSAPublicNumbers(e, n).public_key().verify(sig, h, padding.PKCS1v15(), hh)
        else:
            return tk.decode(errors="replace"), None
        return tf.decode(errors="replace"), True
    except InvalidSignature:
        return tf.decode(errors="replace"), False


# ---------------- unencrypted transport ----------------

class Timeout(Exception):
    pass


class Closed(Exception):
    pass


class Connection:
    def __init__(self, s, timeout):
        self.s, self.buf, self.timeout = s, b"", timeout
        self.s.settimeout(timeout)

    def _read(self, n):
        while len(self.buf) < n:
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                raise Timeout()
            except ConnectionResetError:
                raise Closed("RST")
            if not d:
                raise Closed("FIN")
            self.buf += d
        r, self.buf = self.buf[:n], self.buf[n:]
        return r

    def version_line(self):
        while True:
            l = b""
            while not l.endswith(b"\n"):
                l += self._read(1)
                if len(l) > 8192:
                    raise ValueError("version line too long")
            log("  <- line:", repr(l))
            if l.startswith(b"SSH-"):
                return l.rstrip(b"\r\n")

    def send_line(self, l):
        self.s.sendall(l + b"\r\n")

    def send(self, payload, name=None):
        pad = 8 - ((5 + len(payload)) % 8)
        if pad < 4:
            pad += 8
        self.s.sendall(u32(1 + len(payload) + pad) + bytes([pad]) + payload + os.urandom(pad))
        log("  -> %s (%d B payload)" % (name or MESSAGES.get(payload[0], payload[0]), len(payload)))

    def recv(self):
        """Returns (payload, raw packet bytes)."""
        hdr = self._read(4)
        n = struct.unpack(">I", hdr)[0]
        if n > 262144 or n < 5:
            raise ValueError("impossible packet length: %d (%s): encrypted data?" % (n, hexa(hdr)))
        body = self._read(n)
        pad = body[0]
        return body[1:n - pad], hdr + body

    def recv_useful(self, context):
        """Like recv(), but skips IGNORE/DEBUG and logs them."""
        while True:
            p, raw = self.recv()
            t = p[0]
            if t in (2, 4):
                log("  <- %s (ignored) %s" % (MESSAGES[t], hexa(p, 80)))
                continue
            return p, raw


def namelist(names):
    return sshstr(",".join(names).encode())


def kexinit(kex, hostkeys):
    return (bytes([20]) + os.urandom(16) + namelist(kex) + namelist(hostkeys) + namelist(CIPHERS) * 2 + namelist(MACS) * 2
            + namelist(["none"]) * 2 + namelist([]) * 2 + b"\x00" + u32(0))


def read_kexinit(p):
    l = Reader(p)
    assert l.byte() == 20
    l.i += 16
    lists = [l.str().decode(errors="replace").split(",") for _ in range(10)]
    return lists, l.byte()


def describe_disconnect(p):
    l = Reader(p)
    l.byte()
    r = l.u32()
    try:
        txt = l.str().decode(errors="replace")
    except Exception:
        txt = "(no readable description)"
    return r, "DISCONNECT reason=%d (%s) «%s»" % (r, REASONS.get(r, "?"), txt)


def wait_reaction(c, who, expect_newkeys):
    """Reads until NEWKEYS, DISCONNECT, close or timeout. Returns (RESULT text, payload of the last message)."""
    t = time.monotonic()
    while True:
        try:
            p, raw = c.recv_useful(who)
        except Timeout:
            return "NO_RESPONSE (timeout of %.0f s)" % c.timeout, None
        except Closed as e:
            return "CLOSES_WITHOUT_MESSAGE (%s, after %.3f s)" % (e, time.monotonic() - t), None
        except ValueError as e:
            return "UNREADABLE_PACKET (%s)" % e, None
        mtype = p[0]
        log("  <- %s; raw packet: %s" % (MESSAGES.get(mtype, mtype), hexa(raw, 160 if mtype != 1 else None)))
        if mtype == 1:
            r, d = describe_disconnect(p)
            return d + " (after %.3f s)" % (time.monotonic() - t), p
        if mtype == 21 and expect_newkeys:
            return "ACCEPTS_NEWKEYS (after %.3f s)" % (time.monotonic() - t), p
        if mtype == 31 and not expect_newkeys:
            return "SENDS_REPLY", p
        if mtype == 3:
            log("  <- UNIMPLEMENTED")
            continue
        return "UNEXPECTED_MESSAGE type %d" % mtype, p


# ---------------- test server (client under test) ----------------

def serve_one(cs, method, defect, timeout, keys):
    m = METHODS[method]
    c = Connection(cs, timeout)
    c.send_line(OWN_VERSION)
    v_c = c.version_line()
    i_s = kexinit([method], [k.alg for k in keys])
    c.send(i_s)
    p, _ = c.recv_useful("kexinit")
    if p[0] == 1:
        return describe_disconnect(p)[1] + " before KEXINIT"
    if p[0] != 20:
        return "UNEXPECTED_MESSAGE %d instead of KEXINIT" % p[0]
    i_c = p
    lists, follows = read_kexinit(i_c)
    log("  client KEXINIT: kex=%s | host keys=%s" % (",".join(lists[0]), ",".join(lists[1])))
    if method not in lists[0]:
        try:
            p, _ = c.recv_useful("after kexinit")
            extra = describe_disconnect(p)[1] if p[0] == 1 else "type %d" % p[0]
        except Exception as e:
            extra = type(e).__name__
        return "NOT_NEGOTIATED (the client does not offer %s; then: %s)" % (method, extra)
    key = next((k for n in lists[1] for k in keys if k.alg == n), None)
    if key is None:
        return "NOT_NEGOTIATED (no common host key algorithm)"
    if follows:
        # RFC 4253 §7: the client already sends a "guessed" key exchange packet; if the guess was wrong, it is ignored.
        guessed_right = lists[0][0] == method and lists[1][0] == key.alg
        log("  the client sends a guessed packet ahead (first_kex_packet_follows); guessed right: %s" % guessed_right)
        if not guessed_right:
            p, raw = c.recv_useful("guessed")
            log("  <- guessed packet discarded: type %d, %d B" % (p[0], len(p)))
    p, raw = c.recv_useful("init")
    if p[0] != 30:
        return "UNEXPECTED_MESSAGE %d instead of message 30" % p[0]
    q_c = Reader(p)
    q_c.byte()
    q_c = q_c.str()
    lpq = PQ[m["pq"]][0] if m["pq"] else 0
    lcl = CL_LEN[m["cl"]]
    log("  <- message 30: C_INIT/Q_C of %d B (expected %d)" % (len(q_c), lpq + lcl))
    if len(q_c) != lpq + lcl:
        return "OWN_ERROR: the client under test sent a C_INIT of unexpected length"
    ek, c_pk1 = q_c[:lpq], q_c[lpq:]
    cl_priv, s_pk1 = cl_keypair(m["cl"])
    k_cl = cl_secret(m["cl"], cl_priv, c_pk1)
    if m["pq"]:
        k_pq, ct = pq_encaps(m["pq"], ek)
    else:
        k_pq, ct = b"", b""
    # --- the defect ---
    k_cl_signed = k_cl
    if defect == "normal":
        q_s = ct + s_pk1
    elif defect == "pq_short":
        q_s = ct[:-1] + s_pk1
    elif defect == "pq_long":
        q_s = ct + b"\x00" + s_pk1
    elif defect == "trailing":
        q_s = ct + s_pk1 + b"\x00"
    elif defect == "cl_zero":
        q_s = ct + bytes(32)
        k_cl_signed = bytes(32)   # what a client that does not check would compute (X25519 with u = 0 gives 0)
    elif defect == "cl_offcurve":
        q_s = ct + off_curve_point(m["cl"], s_pk1)
    elif defect == "cl_compressed":
        q_s = ct + compressed(m["cl"], cl_priv)
    elif defect == "cl_short":
        q_s = ct + s_pk1[:-1]
    elif defect == "cl_long":
        q_s = ct + s_pk1 + b"\x00"
    else:
        raise SystemExit("unknown defect: " + defect)
    k_enc = k_for_h(method, k_pq, k_cl_signed)
    h = exchange_hash(method, v_c, OWN_VERSION, i_c, i_s, key.blob, q_c, q_s, k_enc)
    log("  S_REPLY/Q_S sent: %d B (correct: %d) · defect %s · %s" % (len(q_s), len(ct) + len(s_pk1), defect,
        hexa(q_s[-40:])))
    c.send(bytes([31]) + sshstr(key.blob) + sshstr(q_s) + sshstr(key.sign(h)))
    c.send(bytes([21]), "NEWKEYS")
    res, _ = wait_reaction(c, "reaction", expect_newkeys=True)
    return res


def server(args):
    keys = [HostKey("ssh-ed25519"), HostKey("ecdsa-sha2-nistp256")]
    ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", args.port))
    ls.listen(4)
    ls.settimeout(args.accept_timeout)
    log("READY test server on 127.0.0.1:%d · %s · defect %s" % (args.port, args.method, args.defect))
    for n in range(args.count):
        try:
            cs, addr = ls.accept()
        except socket.timeout:
            log("RESULT: NOBODY_CONNECTS (%.0f s)" % args.accept_timeout)
            break
        log("connection %d from %s" % (n + 1, addr))
        try:
            res = serve_one(cs, args.method, args.defect, args.timeout, keys)
        except (Closed, Timeout) as e:
            res = "CLOSES_WITHOUT_MESSAGE before the key exchange (%s)" % (type(e).__name__ + " " + str(e))
        except Exception as e:
            res = "OWN_ERROR %s: %s" % (type(e).__name__, e)
        log("RESULT: " + res)
        try:
            cs.close()
        except Exception:
            pass
    ls.close()


# ---------------- test client (server under test) ----------------

def build_c_init(method, defect):
    m = METHODS[method]
    cl_priv, c_pk1 = cl_keypair(m["cl"])
    if m["pq"]:
        pq_priv, ek = pq_keypair(m["pq"])
    else:
        pq_priv, ek = None, b""
    if defect == "normal":
        q_c = ek + c_pk1
    elif defect == "pq_short":
        q_c = ek[:-1] + c_pk1
    elif defect == "pq_long":
        q_c = ek + b"\x00" + c_pk1
    elif defect == "trailing":
        q_c = ek + c_pk1 + b"\x00"
    elif defect in ("coef3329", "coef4095"):
        bad = set_coef0(ek, int(defect[4:]))
        assert not passes_fips203_72(bad, m["pq"]) and passes_fips203_72(ek, m["pq"])
        log("  coefficient 0 of the ML-KEM key: %d -> %d (FIPS 203 §7.2 rejects it: checked here)" % (coef(ek, 0), coef(bad, 0)))
        q_c = bad + c_pk1
    elif defect == "cl_zero":
        q_c = ek + bytes(32)
    elif defect == "cl_offcurve":
        q_c = ek + off_curve_point(m["cl"], c_pk1)
    elif defect == "cl_compressed":
        q_c = ek + compressed(m["cl"], cl_priv)
    elif defect == "cl_short":
        q_c = ek + c_pk1[:-1]
    elif defect == "cl_long":
        q_c = ek + c_pk1 + b"\x00"
    else:
        raise SystemExit("unknown defect: " + defect)
    return q_c, cl_priv, pq_priv, ek, c_pk1


def check_reply(method, p, v_c, v_s, i_c, i_s, q_c, cl_priv, pq_priv, ek, c_pk1, defect):
    """Analyses the reply of the server under test: lengths, K and the signature over our H."""
    m = METHODS[method]
    l = Reader(p)
    l.byte()
    k_s, q_s, signature = l.str(), l.str(), l.str()
    lpq = PQ[m["pq"]][1] if m["pq"] else 0
    lcl = CL_LEN[m["cl"]]
    log("  REPLY: K_S %d B, S_REPLY/Q_S %d B (expected %d), signature %d B, %d B left over" % (len(k_s), len(q_s), lpq + lcl, len(signature), len(l.rest())))
    if len(q_s) != lpq + lcl:
        return "S_REPLY of unexpected length"
    ct, s_pk1 = q_s[:lpq], q_s[lpq:]
    try:
        k_cl = cl_secret(m["cl"], cl_priv, s_pk1)
    except Exception as e:
        return "could not compute K_CL: %s" % e
    k_pq = pq_decaps(m["pq"], pq_priv, ct) if m["pq"] else b""
    variants = [("C_INIT as sent", q_c)]
    if defect != "normal":
        variants.append(("C_INIT without the defect", ek + c_pk1))
    for name, qc in variants:
        h = exchange_hash(method, v_c, v_s, i_c, i_s, k_s, qc, q_s, k_for_h(method, k_pq, k_cl))
        alg, ok = verify_signature(k_s, signature, h)
        log("  signature %s over our H (%s): %s" % (alg, name, {True: "VERIFIES", False: "does not verify", None: "type not supported"}[ok]))
        if ok:
            return "signature verified with H computed from %s" % name
    return "the signature does not verify with our H (the server derived another secret)"


def client(args):
    method, defect = args.method, args.defect
    s = socket.create_connection(("127.0.0.1", args.port), timeout=args.timeout)
    c = Connection(s, args.timeout)
    log("connected to 127.0.0.1:%d · %s · defect %s" % (args.port, method, defect))
    try:
        c.send_line(OWN_VERSION)
        v_s = c.version_line()
        i_c = kexinit([method], ["ssh-ed25519", "ecdsa-sha2-nistp256", "rsa-sha2-256", "rsa-sha2-512",
                                 "ecdsa-sha2-nistp384"])
        c.send(i_c)
        p, _ = c.recv_useful("kexinit")
        if p[0] == 1:
            return describe_disconnect(p)[1] + " before KEXINIT"
        if p[0] != 20:
            return "UNEXPECTED_MESSAGE %d instead of KEXINIT" % p[0]
        i_s = p
        lists, _ = read_kexinit(i_s)
        log("  server KEXINIT: kex=%s | host keys=%s" % (",".join(lists[0]), ",".join(lists[1])))
        if method not in lists[0]:
            return "NOT_NEGOTIATED (the server does not offer %s)" % method
        q_c, cl_priv, pq_priv, ek, c_pk1 = build_c_init(method, defect)
        log("  C_INIT/Q_C sent: %d B (correct: %d) · defect %s · %s" % (len(q_c), len(ek) + len(c_pk1), defect, hexa(q_c[-40:])))
        c.send(bytes([30]) + sshstr(q_c))
        res, p = wait_reaction(c, "reaction", expect_newkeys=False)
        if not res.startswith("SENDS_REPLY"):
            return res
        note = check_reply(method, p, OWN_VERSION, v_s, i_c, i_s, q_c, cl_priv, pq_priv, ek, c_pk1, defect)
        res2, _ = wait_reaction(c, "after REPLY", expect_newkeys=True)
        if res2.startswith("ACCEPTS_NEWKEYS"):
            c.send(bytes([21]), "NEWKEYS")
            return "SENDS_REPLY and NEWKEYS (%s)" % note
        return "SENDS_REPLY (%s); then %s" % (note, res2)
    except Closed as e:
        return "CLOSES_WITHOUT_MESSAGE before the key exchange (%s)" % e
    except Timeout:
        return "NO_RESPONSE before the key exchange"
    finally:
        try:
            s.close()
        except Exception:
            pass


def selftest(_args):
    """Our client against our server, normal case, every method (checks the script, not the standards)."""
    import subprocess
    for i, method in enumerate(m for m in METHODS if "@" not in m):
        port = 6990 + i
        srv = subprocess.Popen([sys.executable, "-I", __file__, "server", "--port", str(port), "--method", method,
                                "--defect", "normal", "--count", "1", "--timeout", "5"], stdout=subprocess.PIPE, text=True)
        for _ in range(100):
            l = srv.stdout.readline()
            if "READY" in l:
                break
        a = argparse.Namespace(port=port, method=method, defect="normal", timeout=5)
        r = client(a)
        out, _ = srv.communicate(timeout=20)
        rs = [l for l in out.splitlines() if "RESULT" in l]
        print("%-28s client: %s | server: %s" % (method, r, rs[-1] if rs else "?"))


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="command", required=True)
    for n in ("server", "client"):
        sp = sub.add_parser(n)
        sp.add_argument("--port", type=int, required=True)
        sp.add_argument("--method", required=True, choices=sorted(METHODS))
        sp.add_argument("--defect", default="normal")
        sp.add_argument("--timeout", type=float, default=10)
        if n == "server":
            sp.add_argument("--count", type=int, default=1)
            sp.add_argument("--accept-timeout", type=float, default=60)
    sub.add_parser("selftest")
    a = ap.parse_args()
    if a.command == "server":
        server(a)
    elif a.command == "client":
        log("RESULT: " + client(a))
    else:
        selftest(a)


if __name__ == "__main__":
    main()
