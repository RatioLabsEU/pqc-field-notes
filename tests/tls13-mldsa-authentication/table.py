#!/usr/bin/env python3
"""table.py · summarises the logs of run.sh in a case-by-case table (Markdown).

  python -I table.py <log dir>  > table.md
  python -I table.py --summary <log dir>  > summary.md

For each log cli_<impl>.log / srv_<impl>.log (logs with a probe suffix are skipped): per case (certificate, scheme of
the CertificateVerify, defect, signature schemes), the response in each repetition, whether they all agree, what the standard fixes and the verdict:
  conforms / DOES NOT CONFORM (MUST) / not fixed (the behaviour is recorded) / control.

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import glob
import os
import re
import sys

HEAD = re.compile(r"^----- \[(client|server) (\S+)\] tls13_mldsa_peer (?:server|client): cert (\S+), "
                  r"scheme (of the key|\S+), defect (\S+), (?:client|server) sigalgs (\S+) \(repetition (\d+)\)")
PEER_LINE = re.compile(r"^\s+tls13_mldsa_peer (?:server|client)\|")
LOG_NAME = re.compile(r"^(cli|srv)_[a-z0-9.-]+\.log$")


def response(line):
    """Summarises the RESULT line of tls13_mldsa_peer."""
    m = re.search(r"ABORTED with alert: level (\d+), ([a-z_0-9]+)", line)
    if m:
        key = re.search(r"key (s_ap|s_hs|c_hs|plaintext)", line)
        extra = (" [%s]" % key.group(1)) if key and key.group(1) not in ("c_hs",) else ""
        return m.group(2) + ("" if m.group(1) == "2" else " (level %s)" % m.group(1)) + extra
    if "HANDSHAKE COMPLETE" in line or "ACCEPTED" in line:
        return "ACCEPTS"
    if "NO CertificateRequest" in line:
        return "no CertificateRequest"
    if "closed without alert" in line or "the server closed" in line:
        return "closed without alert"
    if "did not answer" in line or "nothing more from the server" in line:
        return "no answer"
    if "does not decrypt" in line:
        return "undecryptable record"
    if "does not reach the server Finished" in line or "aborted after the ClientHello" in line:
        return "failure before our flight: " + line.split(":", 2)[-1].strip()[:60]
    return "?: " + line[-80:]


def expected(cert, defect, sigalgs, scheme):
    """(what the standard fixes, kind) with kind in {MUST, SCHEME, NOTFIXED, NOTFIXED_CERT, CONTROL}."""
    if scheme != "of the key":
        if cert.startswith("leafec"):
            return ("must not be accepted (RFC 9846 §4.3.3: ecdsa_secp384r1_sha384 is ECDSA with P-384, and the key is "
                    "P-256); ECDSA control of the scheme case", "SCHEME")
        return ("must not be accepted (draft §3.2: verified with ML-DSA.Verify of the level of the scheme; FIPS 204 "
                "§3.6.2: a key of another length \"shall return false\"). Alert: decrypt_error on the strict reading; "
                "illegal_parameter is also defensible", "SCHEME")
    if sigalgs == "limited":
        if cert == "leaf65":
            return "complete (control of the limited list)", "CONTROL"
        return "not fixed (scheme not offered; MUST only on the sender, RFC 9846 §4.5.2)", "NOTFIXED"
    if "_null_spki" in cert or "_null_sig" in cert:
        return ("not fixed for the receiver (RFC 9881 §2-3: MUST on the issuer); if it aborts, a certificate alert",
                "NOTFIXED_CERT")
    if cert.endswith("_ku"):
        return ("not fixed for the receiver (RFC 9846 §4.5.1.2: MUST on the sender); if it aborts, a certificate alert",
                "NOTFIXED_CERT")
    if defect == "normal":
        return "complete", "CONTROL"
    return "decrypt_error (RFC 9846 §4.5.2; FIPS 204 §3.6.2 / draft §3.2)", "MUST"


CERT_ALERTS = {"bad_certificate", "unsupported_certificate", "certificate_unknown", "unknown_ca",
               "certificate_expired", "certificate_revoked", "access_denied"}


def verdict(resp, kind):
    r = resp.split(" [")[0]
    if kind == "CONTROL":
        return "control ok" if r == "ACCEPTS" else "**CONTROL FAILED**"
    if kind == "MUST":
        if r == "ACCEPTS":
            return "**DOES NOT CONFORM (accepts)**"
        if r == "decrypt_error":
            return "conforms"
        if r in ("closed without alert", "no answer"):
            return "conforms (aborts without alert)"
        return "**DOES NOT CONFORM (alert %s)**" % r
    if kind == "SCHEME":
        if r == "ACCEPTS":
            return "**DOES NOT CONFORM (accepts)**"
        if r in ("decrypt_error", "illegal_parameter"):
            return "conforms (rejects with %s)" % r
        if r in ("closed without alert", "no answer"):
            return "conforms (aborts without alert)"
        return "rejects (alert %s)" % r
    if kind == "NOTFIXED_CERT":
        if r == "ACCEPTS":
            return "accepts (not fixed)"
        if r in CERT_ALERTS:
            return "rejects (%s)" % r
        if r in ("closed without alert", "no answer"):
            return "rejects without alert"
        return "rejects with %s (not a certificate-related alert; RFC 9846 §4.5.1.2)" % r
    return "accepts" if r == "ACCEPTS" else "rejects (%s)" % r


def read_log(path):
    cases = {}
    order = []
    current = None
    for line in open(path, encoding="utf-8", errors="replace"):
        m = HEAD.match(line)
        if m:
            side, impl, cert, scheme, defect, sigalgs, rep = m.groups()
            current = (cert, defect, sigalgs, scheme)
            if current not in cases:
                cases[current] = []
                order.append(current)
            cases[current].append(None)
            continue
        if current and "RESULT" in line and PEER_LINE.match(line):
            cases[current][-1] = response(line.strip())
    return order, cases


OWN = "of the key"
SUMMARY_GROUPS = [
    ("signature -1/+1/+16 B", lambda c, d, f, s: not c.startswith("leafec") and c[-2:].isdigit()
     and d in ("sig_short", "sig_long", "sig_long16")),
    ("non-empty ctx", lambda c, d, f, s: d == "ctx"),
    ("HashML-DSA", lambda c, d, f, s: d == "hash"),
    ("scheme of another level", lambda c, d, f, s: s != OWN and not c.startswith("leafec")),
    ("not offered", lambda c, d, f, s: f == "limited" and c == "leaf44"),
    ("NULL in SPKI", lambda c, d, f, s: c.endswith("_null_spki")),
    ("NULL in signature", lambda c, d, f, s: c.startswith("leaf") and not c.startswith("leafec") and c.endswith("_null_sig")),
    ("KU without digitalSignature", lambda c, d, f, s: not c.startswith("leafec") and c.endswith("_ku")),
    ("EC: signature -1/+1/+16 B", lambda c, d, f, s: c == "leafec" and d in ("sig_short", "sig_long", "sig_long16")),
    ("EC: P-256 key under the P-384 scheme", lambda c, d, f, s: c == "leafec" and s != OWN),
    ("EC: NULL in signature", lambda c, d, f, s: c == "leafec_null_sig"),
    ("EC: KU without digitalSignature", lambda c, d, f, s: c == "leafec_ku"),
]


def summary(d):
    """One row per log: for each group of cases, the distinct responses (without the encryption key)."""
    print("| Log | " + " | ".join(g for g, _ in SUMMARY_GROUPS) + " |")
    print("|---" * (len(SUMMARY_GROUPS) + 1) + "|")
    for path in sorted(glob.glob(os.path.join(d, "*.log"))):
        base = os.path.basename(path)
        if not LOG_NAME.match(base):
            continue
        order, cases = read_log(path)
        cells = []
        for _, pred in SUMMARY_GROUPS:
            rs = sorted({(r or "?").split(" [")[0].replace(" (level 1)", "") for k in order if pred(*k) for r in cases[k]})
            cells.append(", ".join(rs) if rs else "—")
        print("| %s | %s |" % (base[:-4], " | ".join(cells)))


def main():
    if sys.argv[1] == "--summary":
        summary(sys.argv[2])
        return
    d = sys.argv[1]
    print("# ML-DSA authentication in TLS 1.3 · case-by-case table\n")
    print("Generated with `table.py` from the logs of `run.sh`. \"client\" = the client under test receives the "
          "certificate and the CertificateVerify of `tls13_mldsa_peer.py`; \"server\" = the server under test, with "
          "client authentication required, receives those of the `tls13_mldsa_peer.py` client. In brackets, the key "
          "under which the server alert arrived when it is not the expected application key (`s_hs`).\n")
    for path in sorted(glob.glob(os.path.join(d, "*.log"))):
        base = os.path.basename(path)
        if not LOG_NAME.match(base):
            continue
        order, cases = read_log(path)
        if not order:
            continue
        print("## %s\n" % base)
        print("| Certificate | Scheme | Defect | Signature schemes | Responses | Standard | Verdict |")
        print("|---|---|---|---|---|---|---|")
        for k in order:
            rs = cases[k]
            same = len(set(rs)) == 1
            norm, kind = expected(*k)
            v = verdict(rs[0] or "?", kind) if same else "**responses differ**"
            print("| %s | %s | %s | %s | %s | %s | %s |" % (k[0], k[3], k[1], k[2], " / ".join(r or "?" for r in rs), norm, v))
        print()


if __name__ == "__main__":
    main()
