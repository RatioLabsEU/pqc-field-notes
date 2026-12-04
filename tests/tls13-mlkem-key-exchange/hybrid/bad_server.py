#!/usr/bin/env python3
"""Hybrid key exchange tests · TLS 1.3 test server for the CLIENT SIDE: it answers the ClientHello with a ServerHello
whose hybrid share has one specific defect, and records how the client reacts.
Listens on 127.0.0.1 only. It does not complete the handshake: it is enough to see whether the client aborts while
processing the ServerHello (plaintext alert), closes without alert, or carries on.

Usage: python bad_server.py --port 5443 --group X25519MLKEM768 --case ct_short [--times 1]
Cases: control, ct_short (ML-KEM ciphertext one byte short), ct_long (one byte too long),
       ecdhe_only (only the ECDHE share), ecdhe_invalid (X25519 u=0 / NIST point off the curve),
       ecdhe_06 (valid NIST point with prefix 0x06/0x07)

If the client does not abort within 3 s, it is sent an encrypted padding record: if it answers with an encrypted
record (its encrypted alert), it installed the handshake keys, that is, it accepted the ServerHello.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""

import argparse
import os
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from raw_tls import *  # noqa

REQUIRES = {
    "control": "continue the handshake (no alert while processing the ServerHello)",
    "ct_short": 'illegal_parameter. RFC 10024 §4.2: "the client MUST check if the ciphertext length matches the '
                'selected group and abort with an illegal_parameter alert if it fails."',
    "ct_long": "illegal_parameter (same citation)",
    "ecdhe_only": "illegal_parameter (same citation: the whole ciphertext is missing)",
    "ecdhe_invalid": 'illegal_parameter. RFC 10024 §4.2 (validity of the ECDHE part) and §4.3 (all-zero secret in X25519).',
    "ecdhe_06": 'RFC 10024 §4.2: the server share is "encoded in the same way as the client share" '
                '(uncompressed form 0x04). No explicit MUST to reject another encoding of a valid point.',
}


def read_client_hello(rd, timeout=10):
    deadline = time.monotonic() + timeout
    while True:
        t, d = rd.record(deadline)
        if t != 22:
            if t == 20:
                continue
            raise RuntimeError("record %d instead of ClientHello" % t)
        rd.hs += d
        if len(rd.hs) >= 4:
            n = int.from_bytes(rd.hs[1:4], "big")
            if len(rd.hs) >= 4 + n:
                m, rd.hs = rd.hs[:4 + n], rd.hs[4 + n:]
                return m


def parse_ch(m):
    c = m[4:]
    p = 2 + 32
    ls = c[p]; sid = c[p + 1:p + 1 + ls]; p += 1 + ls
    lcs = struct.unpack(">H", c[p:p + 2])[0]
    suites = [struct.unpack(">H", c[p + 2 + i:p + 4 + i])[0] for i in range(0, lcs, 2)]
    p += 2 + lcs
    p += 1 + c[p]
    lext = struct.unpack(">H", c[p:p + 2])[0]; p += 2
    end = p + lext
    shares, groups = {}, []
    while p < end:
        t, l = struct.unpack(">HH", c[p:p + 4]); p += 4
        d = c[p:p + l]; p += l
        if t == 51:
            q = 2
            while q < len(d):
                g, lk = struct.unpack(">HH", d[q:q + 4]); q += 4
                shares[g] = d[q:q + lk]; q += lk
        elif t == 10:
            groups = [struct.unpack(">H", d[2 + i:4 + i])[0] for i in range(0, len(d) - 2, 2)]
    return dict(sid=sid, suites=suites, shares=shares, groups=groups)


def hrr(sid, suite, group):
    exts = ext(43, b"\x03\x04") + ext(51, u16(group))
    body = b"\x03\x03" + HRR_RANDOM + bytes([len(sid)]) + sid + u16(suite) + b"\x00" + u16(len(exts)) + exts
    return b"\x02" + u24(len(body)) + body


def defective_share(G, client_ke, case):
    p = PARAM[G]
    good = server_share(G, client_ke)
    if case == "control":
        return good
    if case == "ct_short":       # removes one byte of the ML-KEM ciphertext (the ECDHE share stays whole)
        if p["pq_first"]:
            return good[:p["ct"] - 1] + good[p["ct"]:]
        return good[:-1]
    if case == "ct_long":
        if p["pq_first"]:
            return good[:p["ct"]] + b"\x00" + good[p["ct"]:]
        return good + b"\x00"
    if case == "ecdhe_only":
        return good[p["ct"]:] if p["pq_first"] else good[:p["ecdhe"]]
    if case == "ecdhe_06":       # valid point with prefix 0x06/0x07 (NIST curves only)
        if p["curve"] is None:
            raise ValueError("does not apply to X25519")
        ec = good[:p["ecdhe"]]
        assert ec_on_curve(p["curve"], ec)
        y = int.from_bytes(ec[1 + p["curve"].baselen:], "big")
        return bytes([6 + (y & 1)]) + ec[1:] + good[p["ecdhe"]:]
    if case == "ecdhe_invalid":
        if p["curve"] is None:
            return good[:p["ct"]] + bytes(32)
        ec = good[:p["ecdhe"]]
        c2 = ec[:-1] + bytes([ec[-1] ^ 1])
        assert not ec_on_curve(p["curve"], c2)
        return c2 + good[p["ecdhe"]:]
    raise ValueError(case)


def handle(conn, G, case):
    rd = Reader(conn)
    log = []
    ch = parse_ch(read_client_hello(rd))
    log.append("ClientHello: groups offered %s; key_share for %s" % (
        [GROUP_NAME.get(g, hex(g)) for g in ch["groups"]], [GROUP_NAME.get(g, hex(g)) for g in ch["shares"]]))
    suite = 0x1301 if 0x1301 in ch["suites"] else ch["suites"][0]
    if G not in ch["shares"]:
        if G not in ch["groups"]:
            return log + ["the client does not offer %s: case not applicable" % GROUP_NAME[G]], "NOT_APPLICABLE"
        conn.sendall(records(22, hrr(ch["sid"], suite, G), b"\x03\x03"))
        log.append("-> HelloRetryRequest(%s)" % GROUP_NAME[G])
        ch = parse_ch(read_client_hello(rd))
        if G not in ch["shares"]:
            return log + ["2nd ClientHello without a key_share for %s" % GROUP_NAME[G]], "REVIEW"
    ke = ch["shares"][G]
    if len(ke) != {X25519MLKEM768: 1216, SECP256R1MLKEM768: 1249, SECP384R1MLKEM1024: 1665}[G]:
        return log + ["client share of %d B: wrong length" % len(ke)], "BAD_CLIENT_SHARE"
    share = defective_share(G, ke, case)
    sh = server_hello(ch["sid"], suite, G, share)
    conn.sendall(records(22, sh, b"\x03\x03") + bytes([20, 3, 3, 0, 1, 1]))
    log.append("-> ServerHello(%s) with a server share of %d B (%s)" % (GROUP_NAME[G], len(share), case))
    r = wait_answer(rd, 3.0)
    if r == "timeout":
        log.append("<- nothing in 3 s (the client did not abort while processing the ServerHello)")
        conn.sendall(bytes([23, 3, 3, 0, 64]) + os.urandom(64))
        log.append("-> encrypted padding record (64 B)")
        r2 = wait_answer(rd, 3.0)
        log.append("<- " + r2)
        if r2.startswith("encrypted record"):
            return log, "ACCEPTS the ServerHello (installed handshake keys; answered with an encrypted record)"
        if "bad_record_mac" in r2 or "decrypt_error" in r2:
            # the client does not yet encrypt what it writes (it has not sent its Finished), but it tried to decrypt
            # the padding with the handshake read keys: it accepted the server share
            return log, "ACCEPTS the ServerHello (tried to decrypt the padding: %s)" % r2
        return log, "CONTINUES without aborting at the ServerHello (" + r2 + ")"
    log.append("<- " + r)
    return log, r


def wait_answer(rd, s):
    deadline = time.monotonic() + s
    while True:
        try:
            t, d = rd.record(deadline)
        except TimeoutError:
            return "timeout"
        except EOFError as e:
            return "closed without alert (%s)" % e
        if t == 21:
            return "alert %s (level %d)" % (ALERTS.get(d[1], d[1]), d[0])
        if t == 23:
            return "encrypted record (%d B)" % len(d)
        if t == 20:
            continue
        return "record %d" % t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--group", required=True)
    ap.add_argument("--case", required=True)
    ap.add_argument("--times", type=int, default=1)
    a = ap.parse_args()
    G = GROUP_BY_NAME[a.group.lower()]
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", a.port))
    srv.listen(4)
    print("READY %s %s; requires: %s" % (a.group, a.case, REQUIRES.get(a.case, "")), flush=True)
    srv.settimeout(60)
    for i in range(a.times):
        try:
            conn, _ = srv.accept()
        except socket.timeout:
            print("[%d] no client in 60 s" % (i + 1), flush=True)
            break
        try:
            log, res = handle(conn, G, a.case)
        except Exception as e:
            log, res = ["ERROR in the test server: %r" % e], "TEST_SERVER_ERROR"
        finally:
            conn.close()
        for l in log:
            print("[%d]   %s" % (i + 1, l), flush=True)
        print("[%d] RESULT %s %s: %s" % (i + 1, a.group, a.case, res), flush=True)


if __name__ == "__main__":
    main()
