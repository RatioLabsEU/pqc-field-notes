#!/usr/bin/env python3
"""Hybrid key exchange tests · our own cases against a TLS 1.3 SERVER with hybrid groups (RFC 10024).
A case = one or two concrete ClientHello messages + the answer the standard requires.
Connects to 127.0.0.1 only.

Usage: python server_cases.py --port 4431 [--groups X25519MLKEM768,...] [--rounds 2]
                              [--only pattern] [--json output.jsonl]

For each run it writes what was sent (lengths, the case's own preliminary checks) and what was received: exact
alert, close without alert, HelloRetryRequest or ServerHello. If the case could not be sent (error while building it,
server down) it says so, separately.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""

import argparse
import json
import os
import socket
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from raw_tls import *  # noqa: E402,F401

# ---------------- citations (literal text of the standard) ----------------
CITATION = {
    "ek": 'RFC 10024 §4.2: "For all groups, the server MUST perform the encapsulation key check described '
          'in Section 7.2 of [NIST-FIPS-203] on the client\'s encapsulation key and abort with an '
          'illegal_parameter alert if it fails."',
    "ecdhe": 'RFC 10024 §4.2: "For all groups, both client and server MUST process the ECDHE part as described '
             'in Section 4.3.8.2 of [RFC9846], including all validity checks, and abort with an '
             'illegal_parameter alert if it fails."',
    "zero": 'RFC 10024 §4.3: "both client and server MUST calculate the ECDHE part of the shared secret as '
            'described in Section 7.4.2 of [RFC9846], including the all-zero shared secret check for X25519, '
            'and abort the connection with an illegal_parameter alert if it fails."',
    "long": 'RFC 10024 §4.1 (fixed sizes 1216/1249/1665 B) + §4.2 (the check of FIPS 203 §7.2, whose '
            '"Type check" is the length 384k+32) + RFC 9954 §3.2 "the representation and length of elements '
            'MUST be fixed once the algorithm is fixed."',
    "dup_ks": 'RFC 9846 §4.3.8: "Clients MUST NOT offer multiple KeyShareEntry values for the same group. [...] '
              'Servers MAY check for violations of these rules and abort the handshake with an '
              '"illegal_parameter" alert if one is violated."',
    "dup_sg": 'RFC 9846 §4.3.7: "The "named_group_list" MUST NOT contain any duplicate entries.  A recipient MAY '
              'abort a connection with a fatal "illegal_parameter" alert if it detects a duplicate entry."',
    "hrr": 'RFC 9846 §4.2.1: "If the server selects an asymmetric key exchange group and the client did not '
           'offer a compatible "key_share" extension in the initial ClientHello, the server MUST respond with '
           'a HelloRetryRequest (Section 4.2.4) message."',
    "choice": 'RFC 9846 §4.3.8: "Servers that wish to respect the client\'s group preferences SHOULD first '
              'select a group based on "supported_groups" and then either send a ServerHello or a '
              'HelloRetryRequest depending on the contents of KeyshareClientHello."',
    "ch2": 'RFC 9846 §4.2.2 / §4.3.8: the client "MUST replace the original "key_share" extension with one '
           'containing only a new KeyShareEntry for the group indicated in the selected_group field". '
           'The standard does not say what the server does if the client does not comply.',
    "control": 'RFC 10024 §4.2: size of the server share 1120 / 1153 / 1665 B; RFC 9954 §3.2 fixed lengths.',
    "point": 'RFC 10024 §4.1: "The ECDHE share is the serialized value of the uncompressed ECDHE point '
             'representation as defined in Section 4.3.8.2 of [RFC9846]." (struct with legacy_form = 4). '
             'There is no explicit MUST to reject another encoding of a valid point.',
    "alert": 'RFC 9846 §6.2: "SHOULD send an appropriate fatal alert and MUST close the connection [...] '
             'The phrases [...] "abort the handshake with an X alert" mean that the implementation MUST send '
             'alert X if it sends any alert."',
}

SERVER_SHARE_LEN = {X25519MLKEM768: 1120, SECP256R1MLKEM768: 1153, SECP384R1MLKEM1024: 1665}


class Case:
    def __init__(self, id, group, desc, ch1, requires, citation, ch2=None, note=""):
        self.id, self.group, self.desc = id, group, desc
        self.ch1, self.ch2 = ch1, ch2      # ch1() -> (message, state, info); ch2(state, hrr) -> (message, info)
        self.requires, self.citation, self.note = requires, citation, note


# ---------------- building each case ----------------

def ch_simple(groups, entries, info=""):
    msg, st = client_hello(groups, entries)
    st["groups"], st["entries"] = groups, entries
    return msg, st, info


def cases_for_group(G):
    p = PARAM[G]
    k, gn = p["k"], GROUP_NAME[G]
    cases = []

    # (a) encapsulation key with a coefficient out of range
    def ek_coef(i, v):
        def f():
            ke, sec = client_share(G)
            ek, ec = split_client_share(G, ke)
            ek2 = set_coefficient(ek, i, v)
            assert coefficient(ek2, i) == v and not modulus_check(ek2, k), "the case is not what it says"
            assert modulus_check(ek, k)
            return ch_simple([G], [(G, join_client_share(G, ek2, ec))],
                             "coefficient %d = %d; rest of ek valid; ECDHE share valid" % (i, v))
        return f
    for i, v in [(0, 3329), (0, 4095), (256 * k - 1, 3329)]:
        cases.append(Case("a.coef%d=%d" % (i, v), G, "ek with coefficient %d = %d (>= q)" % (i, v),
                          ek_coef(i, v), "IP", CITATION["ek"]))

    # (b) wrong lengths of the client share
    def length(mode):
        def f():
            ke, sec = client_share(G)
            ek, ec = split_client_share(G, ke)
            if mode == "+1":
                x = ke + b"\x00"
            elif mode == "-1":
                x = ke[:-1]
            elif mode == "ecdhe_only":
                x = ec
            elif mode == "mlkem_only":
                x = ek
            elif mode == "swapped":
                x = (ec + ek) if p["pq_first"] else (ek + ec)
                ek_r, ec_r = split_client_share(G, x)
                if p["curve"] is None:
                    assert not modulus_check(ek_r, k), "by chance the swapped ek passes; retry"
                else:
                    assert not ec_on_curve(p["curve"], ec_r)
            return ch_simple([G], [(G, x)], "length %d B (correct %d B)" % (len(x), len(ke)))
        return f
    for mode, d in [("+1", "one extra byte (0x00 at the end)"), ("-1", "one byte short"),
                    ("ecdhe_only", "only the ECDHE share"), ("mlkem_only", "only the ML-KEM share"),
                    ("swapped", "the two shares in swapped order (correct length)")]:
        cases.append(Case("b.%s" % mode, G, d, length(mode), "IP_long" if mode != "swapped" else "IP",
                          CITATION["long"] if mode != "swapped" else CITATION["ek"] + " / " + CITATION["ecdhe"]))

    # (c) invalid ECDHE share
    if p["curve"] is None:
        for name, u in U_SMALL_ORDER.items():
            def f(u=u, name=name):
                assert x25519_gives_zero(u), "u does not give zero: %s" % name
                ke, sec = client_share(G)
                ek, ec = split_client_share(G, ke)
                return ch_simple([G], [(G, join_client_share(G, ek, u))], "X25519 %s (checked: all-zero secret)" % name)
            cases.append(Case("c.x25519 %s" % name, G, "X25519 share %s" % name, f, "IP", CITATION["zero"]))
    else:
        curve = p["curve"]
        n = curve.baselen
        def nist(mode):
            def f():
                ke, sec = client_share(G)
                ek, ec = split_client_share(G, ke)
                x = int.from_bytes(ec[1:1 + n], "big"); y = int.from_bytes(ec[1 + n:], "big")
                pp = curve.curve.p()
                if mode == "y+1":
                    c2 = b"\x04" + x.to_bytes(n, "big") + ((y + 1) % pp).to_bytes(n, "big")
                    assert not ec_on_curve(curve, c2)
                elif mode == "x=p":
                    c2 = b"\x04" + pp.to_bytes(n, "big") + y.to_bytes(n, "big")
                    assert not ec_on_curve(curve, c2)
                elif mode == "zeros":
                    c2 = bytes(1 + 2 * n)
                elif mode == "0,0":
                    c2 = b"\x04" + bytes(2 * n)
                    assert not ec_on_curve(curve, c2)
                elif mode == "hybrid_form":
                    assert ec_on_curve(curve, ec)
                    c2 = bytes([6 + (y & 1)]) + ec[1:]
                return ch_simple([G], [(G, join_client_share(G, ek, c2))], "ECDHE share %s: prefix 0x%02x" % (mode, c2[0]))
            return f
        for mode, d, req, ci in [("y+1", "point off the curve (Y+1)", "IP", CITATION["ecdhe"]),
                                 ("x=p", "coordinate X = p (out of range)", "IP", CITATION["ecdhe"]),
                                 ("0,0", "point 0x04 || 0 || 0 (not on the curve)", "IP", CITATION["ecdhe"]),
                                 ("zeros", "ECDHE share all zeros (prefix 0x00)", "IP", CITATION["ecdhe"]),
                                 ("hybrid_form", "valid point with hybrid encoding 0x06/0x07", "IP_form", CITATION["point"])]:
            cases.append(Case("c.%s" % mode, G, d, nist(mode), req, ci))

    # (d) repetitions and HelloRetryRequest
    def dup_ks():
        a, _ = client_share(G); b, _ = client_share(G)
        return ch_simple([G], [(G, a), (G, b)], "two valid KeyShareEntry values for %s" % gn)
    cases.append(Case("d.repeated key_share", G, "key_share with the group repeated (two valid entries)",
                      dup_ks, "FREE_IP", CITATION["dup_ks"]))

    def dup_sg():
        a, _ = client_share(G)
        return ch_simple([G, G], [(G, a)], "supported_groups = [%s, %s]" % (gn, gn))
    cases.append(Case("d.repeated supported_groups", G, "supported_groups with the group repeated",
                      dup_sg, "FREE_IP", CITATION["dup_sg"]))

    def no_ks():
        return ch_simple([G], [], "supported_groups = [%s], empty key_share" % gn)

    def ch2_consistent(st, hrr):
        ke, _ = client_share(hrr["group"]) if hrr["group"] in PARAM else (ecdhe_share_only(hrr["group"]), None)
        msg, _ = client_hello(st["groups"], [(hrr["group"], ke)], st["client_random"], st["sid"], hrr["cookie"])
        return msg, "2nd ClientHello with a key_share of %s only" % GROUP_NAME.get(hrr["group"])
    cases.append(Case("d.consistent HRR", G, "only in supported_groups, no key_share: HRR and a correct 2nd ClientHello",
                      no_ks, "HRR_OK", CITATION["hrr"], ch2=ch2_consistent))

    def with_x25519():
        return ch_simple([G, X25519], [(X25519, ecdhe_share_only(X25519))],
                         "supported_groups = [%s, x25519], key_share x25519 only" % gn)
    cases.append(Case("d.preferred without key_share", G, "hybrid group preferred without key_share and x25519 with key_share",
                      with_x25519, "FREE_CHOICE", CITATION["choice"], ch2=ch2_consistent))

    def two_no_ks():
        return ch_simple([G, X25519], [], "supported_groups = [%s, x25519], empty key_share" % gn)

    def ch2_other(st, hrr):
        other = X25519 if hrr["group"] != X25519 else G
        ke = client_share(other)[0] if other in PARAM else ecdhe_share_only(other)
        msg, _ = client_hello(st["groups"], [(other, ke)], st["client_random"], st["sid"], hrr["cookie"])
        return msg, "2nd ClientHello with a key_share of %s (the HRR asked for %s)" % (GROUP_NAME[other], GROUP_NAME.get(hrr["group"]))
    cases.append(Case("d.HRR then 2nd CH for another group", G, "after the HRR, 2nd ClientHello with a key_share of another group",
                      two_no_ks, "FREE_CH2", CITATION["ch2"], ch2=ch2_other))

    def ch2_defect(defect):
        def g(st, hrr):
            if hrr["group"] != G:
                raise RuntimeError("the HRR asked for %s, not %s" % (GROUP_NAME.get(hrr["group"]), gn))
            ke, _ = client_share(G)
            ek, ec = split_client_share(G, ke)
            if defect == "coef":
                ek = set_coefficient(ek, 0, 4095); assert not modulus_check(ek, k)
                x, d = join_client_share(G, ek, ec), "ek with coefficient 0 = 4095"
            elif defect == "ecdhe":
                if p["curve"] is None:
                    x, d = join_client_share(G, ek, bytes(32)), "X25519 u=0"
                else:
                    nn = p["curve"].baselen
                    c2 = ec[:-1] + bytes([ec[-1] ^ 1]); assert not ec_on_curve(p["curve"], c2)
                    x, d = join_client_share(G, ek, c2), "point off the curve"
            else:
                x, d = ke + b"\x00", "one extra byte"
            msg, _ = client_hello(st["groups"], [(G, x)], st["client_random"], st["sid"], hrr["cookie"])
            return msg, "2nd ClientHello with %s" % d
        return g
    for defect, suffix, d, req, ci in [
            ("coef", "with coef", "ek with a coefficient out of range", "IP", CITATION["ek"]),
            ("ecdhe", "with bad ecdhe", "invalid ECDHE share", "IP", CITATION["zero"] if p["curve"] is None else CITATION["ecdhe"]),
            ("long", "too long", "one extra byte", "IP_long", CITATION["long"])]:
        cases.append(Case("d.HRR then 2nd CH %s" % suffix, G, "after the HRR, 2nd ClientHello with %s" % d,
                          no_ks, req, ci, ch2=ch2_defect(defect)))

    # (e) control
    def valid():
        ke, _ = client_share(G)
        return ch_simple([G], [(G, ke)], "valid client share, %d B" % len(ke))
    cases.insert(0, Case("e.control", G, "valid exchange (control)", valid, "SH_OK", CITATION["control"]))
    return cases


def extra_cases():
    """Comparison with the classical (non-hybrid) groups."""
    cases = []

    def p256_valid():
        return ch_simple([SECP256R1], [(SECP256R1, ecdhe_share_only(SECP256R1))], "valid secp256r1")
    cases.append(Case("x.secp256r1 control", SECP256R1, "secp256r1 alone, valid (control)", p256_valid, "SH_CLASSIC", ""))

    def p256_hybrid():
        c = ecdhe_share_only(SECP256R1)
        y = int.from_bytes(c[33:], "big")
        return ch_simple([SECP256R1], [(SECP256R1, bytes([6 + (y & 1)]) + c[1:])], "secp256r1 with prefix 0x0%d" % (6 + (y & 1)))
    cases.append(Case("x.secp256r1 hybrid form", SECP256R1, "secp256r1 alone with hybrid encoding 0x06/0x07",
                      p256_hybrid, "IP_form", 'RFC 9846 §4.3.8.2 (struct UncompressedPointRepresentation, legacy_form = 4)'))

    def x25519_zero():
        return ch_simple([X25519], [(X25519, bytes(32))], "x25519 u=0")
    cases.append(Case("x.x25519 u=0", X25519, "x25519 alone with u=0 (all-zero secret)", x25519_zero, "IP_classic",
                      'RFC 9846 §7.4.2: "Implementations MUST check whether the computed Diffie-Hellman shared secret '
                      'is the all-zero value and abort if so"'))
    return cases


# ---------------- running ----------------

def run_case(port, case, timeout=10.0):
    out = dict(case=case.id, group=GROUP_NAME.get(case.group, case.group), steps=[])
    try:
        for attempt in range(5):
            try:
                msg, st, info = case.ch1()
                break
            except AssertionError as e:
                if "by chance" in str(e) and attempt < 4:
                    continue
                raise
    except Exception as e:
        out["our_error"] = "not sent: error while building the ClientHello: %r" % e
        return out
    try:
        s = socket.create_connection(("127.0.0.1", port), timeout=10)
    except OSError as e:
        out["our_error"] = "not sent: could not connect (%s)" % e
        return out
    try:
        rd = Reader(s)
        s.sendall(records(22, msg))
        out["steps"].append(dict(sent="ClientHello %d B: %s" % (len(msg), info)))
        r = read_response(rd, timeout)
        out["steps"].append(dict(received=summary(r), r={k: v for k, v in r.items() if k in ("type", "alert", "group", "encrypted_after", "alert_after")},
                                 lk=len(r["key_exchange"]) if r.get("key_exchange") is not None else None))
        if case.ch2 and r["type"] == "hrr":
            try:
                msg2, info2 = case.ch2(st, r)
            except Exception as e:
                out["our_error"] = "2nd ClientHello not sent: %r" % e
                return out
            # RFC 9846 §5.1: after a HelloRetryRequest the record carries legacy_record_version 0x0303
            # (only the initial ClientHello may carry 0x0301). Go checks it and answers protocol_version.
            s.sendall(records(22, msg2, b"\x03\x03"))
            out["steps"].append(dict(sent="ClientHello 2 %d B: %s" % (len(msg2), info2)))
            r2 = read_response(rd, timeout)
            out["steps"].append(dict(received=summary(r2), r={k: v for k, v in r2.items() if k in ("type", "alert", "group", "encrypted_after", "alert_after")},
                                     lk=len(r2["key_exchange"]) if r2.get("key_exchange") is not None else None))
    except (BrokenPipeError, ConnectionResetError) as e:
        out["steps"].append(dict(received="closed without alert (while sending: %s)" % e.__class__.__name__,
                                 r=dict(type="close")))
    finally:
        s.close()
    return out


def verdict(case, out):
    """Returns (category, text). Categories: CONFORMS, MUST, MUST_ALERT, SHOULD, FREE, NOT_APPLICABLE, OUR_SIDE, REVIEW."""
    if "our_error" in out and len(out["steps"]) < 2:
        return "OUR_SIDE", out["our_error"]
    rs = [p["r"] for p in out["steps"] if "r" in p]
    last = dict(rs[-1])
    req = case.requires
    G = case.group
    after_sh = ""
    # ServerHello followed by a plaintext alert and no encrypted record: the server aborted AFTER sending its
    # ServerHello (it did not accept). It is treated as that alert.
    if last["type"] == "server_hello" and last.get("alert_after") and not last.get("encrypted_after"):
        after_sh = " (after sending ServerHello)"
        last = dict(type="alert", alert=last["alert_after"], level=2)
    elif last["type"] == "server_hello" and not last.get("encrypted_after") and req not in ("SH_OK", "SH_CLASSIC", "HRR_OK"):
        return "REVIEW", "ServerHello with no encrypted records after it and no alert"
    t = last["type"]
    if t == "alert" and last["alert"] == "close_notify" and req in ("IP_classic", "IP_form"):
        # the standard does not fix the alert: close_notify is not "an appropriate fatal alert" (SHOULD)
        return "SHOULD", "aborts%s with close_notify, which is not an error alert (RFC 9846 §6.2: SHOULD send an appropriate fatal alert)" % after_sh
    if t == "alert" and last["alert"] == "close_notify" and req in ("IP", "IP_long"):
        # the standard fixes illegal_parameter: close_notify is also "any alert" (RFC 9846 §6.2, MUST)
        return "MUST_ALERT", "aborts%s with close_notify instead of illegal_parameter (RFC 9846 §6.2: MUST send alert X if it sends any alert)" % after_sh

    if req in ("SH_OK", "SH_CLASSIC"):
        if t == "server_hello" and last.get("group") == G:
            lk = [p for p in out["steps"] if "r" in p][-1]["lk"]
            if req == "SH_OK" and lk != SERVER_SHARE_LEN[G]:
                return "MUST", "server share of %s B (must be %d)" % (lk, SERVER_SHARE_LEN[G])
            return "CONFORMS", "ServerHello(%s)" % GROUP_NAME[G]
        if t == "alert" and last["alert"] in ("handshake_failure", "insufficient_security"):
            return "NOT_APPLICABLE", "group not supported or not enabled (%s)" % last["alert"]
        if t == "hrr":
            return "NOT_APPLICABLE", "answers HRR(%s): does not choose %s" % (GROUP_NAME.get(last["group"]), GROUP_NAME[G])
        return "REVIEW", "control without ServerHello"

    if req in ("IP", "IP_long", "IP_form", "IP_classic"):
        if t == "alert":
            if last["alert"] == "illegal_parameter":
                return "CONFORMS", "illegal_parameter" + after_sh
            if req == "IP_long" and last["alert"] == "decode_error":
                return "FREE", "decode_error%s (the standard leads to illegal_parameter through FIPS 203 §7.2, but RFC 9846 §6 gives decode_error for lengths; not unambiguous)" % after_sh
            if req == "IP_form":
                return "FREE", "rejects with %s%s" % (last["alert"], after_sh)
            if req == "IP_classic":
                # RFC 9846 §7.4.2 says "abort" with no specific alert: the alert is a SHOULD (§6.2)
                return "FREE", "aborts with %s%s (for x25519 alone the standard does not fix the alert)" % (last["alert"], after_sh)
            if last["alert"] in ("handshake_failure", "insufficient_security") and len(rs) == 1 and case.ch2 is None:
                return "REVIEW", "alert %s (group not supported?)" % last["alert"]
            return "MUST_ALERT", "aborts%s, but with %s instead of illegal_parameter" % (after_sh, last["alert"])
        if t == "close":
            return "SHOULD", "aborts by closing without alert"
        if t == "server_hello":
            if req == "IP_form":
                return "FREE", "accepts the uncompressed form other than 0x04 (ServerHello)"
            return "MUST", "accepts: answers ServerHello(%s) with its share (%d encrypted records after it)" % (
                GROUP_NAME.get(last.get("group"), last.get("group")), last.get("encrypted_after", 0))
        if t == "hrr":
            if len(rs) == 1 and last.get("group") == G:
                return "REVIEW", "answers HelloRetryRequest asking for the same group whose key_share was already there"
            return "REVIEW", "answers HelloRetryRequest(%s)" % GROUP_NAME.get(last.get("group"))
        return "REVIEW", "answer: %s" % t

    if req == "FREE_IP":
        if t == "alert":
            return "FREE", "aborts with %s" % last["alert"]
        if t == "server_hello":
            return "FREE", "accepts (ServerHello %s)" % GROUP_NAME.get(last.get("group"))
        if t == "close":
            return "FREE", "closes without alert"
        return "FREE", t

    if req == "HRR_OK":
        if len(rs) >= 1 and rs[0]["type"] == "hrr":
            if rs[0].get("group") != G:
                return "REVIEW", "HRR asks for %s" % GROUP_NAME.get(rs[0].get("group"))
            if len(rs) == 2 and rs[1]["type"] == "server_hello" and rs[1].get("group") == G:
                lk = [p for p in out["steps"] if "r" in p][-1]["lk"]
                if lk != SERVER_SHARE_LEN[G]:
                    return "MUST", "server share of %s B after HRR" % lk
                return "CONFORMS", "HRR(%s) and ServerHello(%s)" % (GROUP_NAME[G], GROUP_NAME[G])
            return "REVIEW", "correct HRR but the 2nd ClientHello gives: %s" % rs[-1]["type"]
        if rs[0]["type"] == "alert" and rs[0]["alert"] in ("handshake_failure", "insufficient_security"):
            return "NOT_APPLICABLE", "group not supported (%s)" % rs[0]["alert"]
        return "MUST", "does not send HelloRetryRequest: %s" % rs[0]["type"]

    if req == "FREE_CHOICE":
        if rs[0]["type"] == "server_hello":
            return "FREE", "chooses x25519 without HRR"
        if rs[0]["type"] == "hrr":
            fin = rs[-1]
            return "FREE", "HRR(%s); after the 2nd ClientHello: %s" % (
                GROUP_NAME.get(rs[0].get("group")), fin["type"] + ("(" + GROUP_NAME.get(fin.get("group"), "") + ")" if fin.get("group") else ""))
        return "REVIEW", rs[0]["type"]

    if req == "FREE_CH2":
        if rs[0]["type"] != "hrr":
            return "REVIEW", "there was no HRR: %s" % rs[0]["type"]
        if len(rs) < 2:
            return "REVIEW", "no answer to the 2nd ClientHello"
        if t == "alert":
            return "FREE", "HRR(%s) and then aborts with %s" % (GROUP_NAME.get(rs[0].get("group")), last["alert"])
        if t == "server_hello":
            return "FREE", "HRR(%s) and then ACCEPTS %s (a conforming client would abort: RFC 9846 §4.3.8)" % (
                GROUP_NAME.get(rs[0].get("group")), GROUP_NAME.get(last.get("group")))
        if t == "hrr":
            return "FREE", "sends a second HRR"
        return "FREE", t
    return "REVIEW", "unknown requirement"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--groups", default="X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024")
    ap.add_argument("--rounds", type=int, default=2)
    ap.add_argument("--only", default="")
    ap.add_argument("--json", default="")
    ap.add_argument("--timeout", type=float, default=10.0, help="seconds to wait for the answer")
    a = ap.parse_args()
    groups = [GROUP_BY_NAME[g.strip().lower()] for g in a.groups.split(",") if g.strip()]
    cases = []
    for G in groups:
        cases += cases_for_group(G)
    cases += extra_cases()
    if a.only:
        cases = [c for c in cases if a.only in c.id or a.only in GROUP_NAME.get(c.group, "")]

    res = {}
    fj = open(a.json, "a") if a.json else None
    for rnd in range(1, a.rounds + 1):
        for c in cases:
            out = run_case(a.port, c, a.timeout)
            cat, txt = verdict(c, out)
            out.update(round=rnd, category=cat, verdict=txt, requires=c.requires)
            res.setdefault((c.group, c.id), []).append((cat, txt, out))
            print("[r%d] %-20s %-40s %-14s %s" % (rnd, GROUP_NAME.get(c.group), c.id, cat, txt), flush=True)
            for step in out["steps"]:
                print("        %s" % (("-> " + step["sent"]) if "sent" in step else ("<- " + step["received"])), flush=True)
            if "our_error" in out:
                print("        !! %s" % out["our_error"], flush=True)
            if fj:
                fj.write(json.dumps(out, ensure_ascii=False, default=str) + "\n")
            time.sleep(0.05)
    print("\n== SUMMARY (%d rounds). A result counts only if it is the same in every round." % a.rounds)
    for c in cases:
        rr = res[(c.group, c.id)]
        cats = {x[0] for x in rr}
        txts = {x[1] for x in rr}
        stable = "stable" if len(cats) == 1 else "DIFFERS BETWEEN ROUNDS"
        print("%-20s %-40s %-14s %-8s %s" % (GROUP_NAME.get(c.group), c.id, "/".join(sorted(cats)), stable, " | ".join(sorted(txts))))
    print("\n== CITATIONS")
    seen = set()
    for c in cases:
        if c.citation and c.citation not in seen:
            seen.add(c.citation)
            print("- [%s] %s" % (c.requires, c.citation))
    print("- [alerts] " + CITATION["alert"])


if __name__ == "__main__":
    main()
