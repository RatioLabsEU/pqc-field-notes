"""Hybrid key exchange tests · shared pieces: build a TLS 1.3 ClientHello or ServerHello byte by byte, generate the
shares of the hybrid groups (RFC 10024) and read the answer of the other end.
Everything is built by hand so that each case sends exactly the bytes it says.
ML-KEM: kyber-py; X25519: tlslite-ng; P-256/P-384: python-ecdsa.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""

import os
import socket
import struct
import time

from kyber_py.ml_kem import ML_KEM_768, ML_KEM_1024
from tlslite.utils.x25519 import x25519, X25519_G
import ecdsa
from ecdsa.ellipticcurve import Point

# --- identifiers (RFC 10024 §7, RFC 9846 §4.3.7) ---
SECP256R1, SECP384R1, X25519 = 0x0017, 0x0018, 0x001D
SECP256R1MLKEM768, X25519MLKEM768, SECP384R1MLKEM1024 = 0x11EB, 0x11EC, 0x11ED
GROUP_NAME = {SECP256R1: "secp256r1", SECP384R1: "secp384r1", X25519: "x25519",
              SECP256R1MLKEM768: "SecP256r1MLKEM768", X25519MLKEM768: "X25519MLKEM768",
              SECP384R1MLKEM1024: "SecP384r1MLKEM1024"}
GROUP_BY_NAME = {v.lower(): k for k, v in GROUP_NAME.items()}
HYBRIDS = [X25519MLKEM768, SECP256R1MLKEM768, SECP384R1MLKEM1024]

ALERTS = {0: "close_notify", 10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
          40: "handshake_failure", 42: "bad_certificate", 47: "illegal_parameter", 50: "decode_error",
          51: "decrypt_error", 70: "protocol_version", 71: "insufficient_security", 80: "internal_error",
          86: "inappropriate_fallback", 90: "user_canceled", 109: "missing_extension",
          110: "unsupported_extension", 112: "unrecognized_name", 116: "certificate_required",
          120: "no_application_protocol"}

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

# Parameters of each hybrid: (ML-KEM, k, length of the ECDHE share, ML-KEM first?, ecdsa curve)
PARAM = {
    X25519MLKEM768: dict(kem=ML_KEM_768, k=3, ecdhe=32, pq_first=True, curve=None, ct=1088),
    SECP256R1MLKEM768: dict(kem=ML_KEM_768, k=3, ecdhe=65, pq_first=False, curve=ecdsa.NIST256p, ct=1088),
    SECP384R1MLKEM1024: dict(kem=ML_KEM_1024, k=4, ecdhe=97, pq_first=False, curve=ecdsa.NIST384p, ct=1568),
}


def u16(n):
    return struct.pack(">H", n)


def u24(n):
    return struct.pack(">I", n)[1:]


# ---------------- ML-KEM: coefficients of the encapsulation key ----------------

def coefficient(ek, i):
    """Coefficient i (12 bits, ByteDecode12) of ek[0:384k]."""
    j, odd = divmod(i, 2)
    b0, b1, b2 = ek[3 * j], ek[3 * j + 1], ek[3 * j + 2]
    return (b1 >> 4) | (b2 << 4) if odd else b0 | ((b1 & 0x0F) << 8)


def set_coefficient(ek, i, v):
    ek = bytearray(ek)
    j, odd = divmod(i, 2)
    if odd:
        ek[3 * j + 1] = (ek[3 * j + 1] & 0x0F) | ((v & 0x0F) << 4)
        ek[3 * j + 2] = (v >> 4) & 0xFF
    else:
        ek[3 * j] = v & 0xFF
        ek[3 * j + 1] = (ek[3 * j + 1] & 0xF0) | ((v >> 8) & 0x0F)
    return bytes(ek)


def modulus_check(ek, k):
    """FIPS 203 §7.2: True if every coefficient of ek[0:384k] is < 3329 and the length is 384k+32."""
    if len(ek) != 384 * k + 32:
        return False
    return all(coefficient(ek, i) < 3329 for i in range(256 * k))


# ---------------- ECDHE shares ----------------

def x25519_pair():
    priv = os.urandom(32)
    return priv, bytes(x25519(bytearray(priv), X25519_G))


def ec_pair(curve):
    sk = ecdsa.SigningKey.generate(curve=curve)
    return sk, sk.verifying_key.to_string("uncompressed")


def ec_on_curve(curve, pub):
    """True if pub (0x04||X||Y) is a point of the curve with coordinates in [0, p)."""
    c = curve.curve
    n = curve.baselen
    if len(pub) != 1 + 2 * n or pub[0] != 4:
        return False
    x = int.from_bytes(pub[1:1 + n], "big")
    y = int.from_bytes(pub[1 + n:], "big")
    if not (0 <= x < c.p() and 0 <= y < c.p()):
        return False
    return c.contains_point(x, y)


# X25519 u values that give an all-zero shared secret (RFC 7748 §6; list of small-order points and their non-canonical
# forms). Each one is checked at run time to give zero.
P25519 = 2 ** 255 - 19


def _le(n):
    return n.to_bytes(32, "little")


U_SMALL_ORDER = {
    "u=0": _le(0),
    "u=1": _le(1),
    "order 8 (e0eb7a7c...)": bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
    "order 8 (5f9c95bc...)": bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
    "u=p-1": _le(P25519 - 1),
    "u=p (non-canonical 0)": _le(P25519),
    "u=p+1 (non-canonical 1)": _le(P25519 + 1),
    "u=0 with bit 255": bytes(31) + b"\x80",
    "order 8 (e0eb...) with bit 255": bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b880"),
}


def x25519_gives_zero(u):
    priv = os.urandom(32)
    return bytes(x25519(bytearray(priv), bytearray(u))) == bytes(32)


# ---------------- client and server shares of the hybrids ----------------

def client_share(group):
    """Returns (key_exchange, secret) with a valid ML-KEM ek and a valid ECDHE share.
    secret = (dk, ECDHE private key) so that it could be decapsulated if needed."""
    p = PARAM[group]
    ek, dk = p["kem"].keygen()
    if p["curve"] is None:
        cpriv, cpub = x25519_pair()
    else:
        cpriv, cpub = ec_pair(p["curve"])
    ke = ek + cpub if p["pq_first"] else cpub + ek
    return ke, dict(ek=ek, dk=dk, cpriv=cpriv, cpub=cpub)


def split_client_share(group, ke):
    """(ek, ECDHE share) of a client key_exchange of the correct length."""
    p = PARAM[group]
    lpq = 384 * p["k"] + 32
    if p["pq_first"]:
        return ke[:lpq], ke[lpq:]
    return ke[p["ecdhe"]:], ke[:p["ecdhe"]]


def join_client_share(group, ek, ecdhe):
    return ek + ecdhe if PARAM[group]["pq_first"] else ecdhe + ek


def server_share(group, client_ke):
    """Encapsulates to the client's ek and generates the server's ECDHE share (valid answer)."""
    p = PARAM[group]
    ek, ecdhe = split_client_share(group, client_ke)
    _, ct = p["kem"].encaps(ek)
    if p["curve"] is None:
        _, spub = x25519_pair()
    else:
        _, spub = ec_pair(p["curve"])
    return (ct + spub) if p["pq_first"] else (spub + ct)


def ecdhe_share_only(group):
    if group == X25519:
        return x25519_pair()[1]
    curve = ecdsa.NIST256p if group == SECP256R1 else ecdsa.NIST384p
    return ec_pair(curve)[1]


# ---------------- messages ----------------

SUITES = [0x1301, 0x1302, 0x1303]
SIGALGS = [0x0804, 0x0805, 0x0806, 0x0403, 0x0503, 0x0603, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601]


def ext(ext_type, data):
    return u16(ext_type) + u16(len(data)) + data


def ext_client_key_share(entries):
    body = b"".join(u16(g) + u16(len(ke)) + ke for g, ke in entries)
    return ext(51, u16(len(body)) + body)


def client_hello(groups, entries, client_random=None, sid=None, cookie=None, sni="localhost"):
    """TLS 1.3 ClientHello. groups: list for supported_groups; entries: [(group, key_exchange)]."""
    client_random = client_random or os.urandom(32)
    sid = os.urandom(32) if sid is None else sid
    exts = b""
    if sni:
        name = sni.encode()
        lst = b"\x00" + u16(len(name)) + name
        exts += ext(0, u16(len(lst)) + lst)
    exts += ext(43, b"\x02\x03\x04")                                            # supported_versions: TLS 1.3 only
    g = b"".join(u16(x) for x in groups)
    exts += ext(10, u16(len(g)) + g)                                             # supported_groups
    f = b"".join(u16(x) for x in SIGALGS)
    exts += ext(13, u16(len(f)) + f)                                             # signature_algorithms
    exts += ext(45, b"\x01\x01")                                                 # psk_key_exchange_modes: psk_dhe_ke
    if cookie is not None:
        exts += ext(44, u16(len(cookie)) + cookie)
    exts += ext_client_key_share(entries)                                        # key_share
    s = b"".join(u16(x) for x in SUITES)
    body = (b"\x03\x03" + client_random + bytes([len(sid)]) + sid + u16(len(s)) + s + b"\x01\x00"
            + u16(len(exts)) + exts)
    return b"\x01" + u24(len(body)) + body, dict(client_random=client_random, sid=sid)


def server_hello(sid, suite, group, key_exchange, server_random=None):
    exts = ext(43, b"\x03\x04") + ext(51, u16(group) + u16(len(key_exchange)) + key_exchange)
    body = (b"\x03\x03" + (server_random or os.urandom(32)) + bytes([len(sid)]) + sid + u16(suite) + b"\x00"
            + u16(len(exts)) + exts)
    return b"\x02" + u24(len(body)) + body


def records(rec_type, data, version=b"\x03\x01"):
    out = b""
    for i in range(0, len(data), 16384):
        chunk = data[i:i + 16384]
        out += bytes([rec_type]) + version + u16(len(chunk)) + chunk
    return out


# ---------------- reading the answer ----------------

class Reader:
    def __init__(self, sock):
        self.s = sock
        self.buf = b""
        self.hs = b""

    def _read(self, n, deadline):
        while len(self.buf) < n:
            self.s.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                d = self.s.recv(65536)
            except socket.timeout:
                raise TimeoutError
            except (ConnectionResetError, BrokenPipeError):
                raise EOFError("reset")
            if not d:
                raise EOFError("fin")
            self.buf += d
        r, self.buf = self.buf[:n], self.buf[n:]
        return r

    def record(self, deadline):
        hdr = self._read(5, deadline)
        n = struct.unpack(">H", hdr[3:5])[0]
        return hdr[0], self._read(n, deadline)


def parse_server_hello(body):
    """Returns a dict with random, hrr, suite, group, key_exchange (or None), cookie, version."""
    p = 0
    p += 2
    rnd = body[p:p + 32]; p += 32
    lsid = body[p]; p += 1 + lsid
    suite = struct.unpack(">H", body[p:p + 2])[0]; p += 2
    p += 1
    lext = struct.unpack(">H", body[p:p + 2])[0]; p += 2
    end = p + lext
    r = dict(hrr=(rnd == HRR_RANDOM), suite=suite, group=None, key_exchange=None, cookie=None, version=None)
    while p < end:
        t, l = struct.unpack(">HH", body[p:p + 4]); p += 4
        d = body[p:p + l]; p += l
        if t == 51:
            r["group"] = struct.unpack(">H", d[:2])[0]
            if not r["hrr"]:
                lk = struct.unpack(">H", d[2:4])[0]
                r["key_exchange"] = d[4:4 + lk]
        elif t == 44:
            lc = struct.unpack(">H", d[:2])[0]
            r["cookie"] = d[2:2 + lc]
        elif t == 43:
            r["version"] = d[:2].hex()
    return r


def read_response(reader, timeout_s=10.0, extra_s=1.5):
    """Reads the answer to a ClientHello. Returns a dict:
       type: 'alert' | 'close' | 'hrr' | 'server_hello' | 'timeout' | 'other'
    For 'server_hello' it keeps reading extra_s seconds to count encrypted records and see whether an alert arrives."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            rec_type, data = reader.record(deadline)
        except TimeoutError:
            return dict(type="timeout")
        except EOFError as e:
            return dict(type="close", detail=str(e))
        if rec_type == 21:
            level, desc = data[0], data[1] if len(data) > 1 else -1
            return dict(type="alert", level=level, alert=ALERTS.get(desc, str(desc)))
        if rec_type == 20:      # compatibility change_cipher_spec
            continue
        if rec_type == 22:
            reader.hs += data
            if len(reader.hs) < 4:
                continue
            n = int.from_bytes(reader.hs[1:4], "big")
            if len(reader.hs) < 4 + n:
                continue
            msg, reader.hs = reader.hs[:4 + n], reader.hs[4 + n:]
            if msg[0] != 2:
                return dict(type="other", detail="handshake message %d" % msg[0])
            sh = parse_server_hello(msg[4:])
            sh["message"] = msg
            if sh["hrr"]:
                sh["type"] = "hrr"
                return sh
            sh["type"] = "server_hello"
            # records that follow: encrypted (23) or a plaintext alert
            encrypted, alert_after = 0, None
            deadline2 = time.monotonic() + extra_s
            while True:
                try:
                    t2, d2 = reader.record(deadline2)
                except (TimeoutError, EOFError):
                    break
                if t2 == 23:
                    encrypted += 1
                elif t2 == 21:
                    alert_after = ALERTS.get(d2[1], str(d2[1]))
                    break
            sh["encrypted_after"] = encrypted
            sh["alert_after"] = alert_after
            return sh
        if rec_type == 23:
            return dict(type="other", detail="encrypted record before ServerHello")
        return dict(type="other", detail="record type %d" % rec_type)


def summary(r):
    t = r["type"]
    if t == "alert":
        return "alert %s%s" % (r["alert"], "" if r["level"] == 2 else " (level %d)" % r["level"])
    if t == "close":
        return "closed without alert (%s)" % r.get("detail", "")
    if t == "hrr":
        return "HelloRetryRequest(%s%s)" % (GROUP_NAME.get(r["group"], r["group"]), ", cookie" if r["cookie"] else "")
    if t == "server_hello":
        lk = len(r["key_exchange"]) if r["key_exchange"] is not None else None
        s = "ServerHello(%s, server share %s B), %d encrypted records after it" % (
            GROUP_NAME.get(r["group"], r["group"]), lk, r["encrypted_after"])
        if r.get("alert_after"):
            s += ", then alert %s" % r["alert_after"]
        return s
    if t == "timeout":
        return "no answer (timeout)"
    return "other: %s" % r.get("detail")
