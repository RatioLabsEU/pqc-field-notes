#!/usr/bin/env python3
"""table.py · summarises the logs of run.sh (srv_<impl>.log and cli_<impl>.log).

Adapted from ../tls13-mlkem-key-exchange/pure/table.py: here the groups with a requirement are the hybrids of
RFC 10024; the 0x06/0x07 point (ecdhe_06) is informational (the standard sets no unambiguous MUST).

  python table.py <log directory> [<file> ...]
  python table.py --compare <log directory> <impl a> <impl b>

For each case (side, implementation, group, defect) it gathers the repetitions and gives:
  - what the test peer saw (alert, complete handshake, HelloRetryRequest, close without alert...);
  - the alert the process under test wrote according to strace (if it wrote one);
  - the assessment against RFC 10024 §4.2/§4.3 (or "control" for the classical groups).
With --compare, the cases in which two implementations behave differently (same script, same cases).

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import os
import re
import sys
from collections import OrderedDict

ALERTS = {"2f": "illegal_parameter", "50": "internal_error", "32": "decode_error", "28": "handshake_failure",
          "33": "decrypt_error", "14": "bad_record_mac", "0a": "unexpected_message", "00": "close_notify",
          "6d": "missing_extension", "47": "insufficient_security"}
HYBRIDS = ("X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024")


def short(line):
    s = line
    if "HANDSHAKE COMPLETE" in s:
        return "handshake complete"
    m = re.search(r"alert(?: in plaintext)?: level (\d), (\w+)", s)
    if m:
        return "alert %s (level %s)" % (m.group(2), m.group(1))
    m = re.search(r"ABORTED with alert: level (\d), (\w+)", s)
    if m:
        return "alert %s (level %s)" % (m.group(2), m.group(1))
    if "HelloRetryRequest" in s and "instead of aborting" in s:
        return "HelloRetryRequest instead of aborting"
    if "ServerHello(" in s and "instead of aborting" in s:
        return "ServerHello instead of aborting"
    if "derived a different secret" in s:
        return "continued and encrypted with another secret"
    if "closed without alert" in s:
        return "closed without alert"
    if "did not answer" in s:
        return "no answer"
    if "NOT_APPLICABLE" in s:
        return "group not offered"
    return s.split(":", 1)[-1].strip()[:80]


def read_log(path):
    cases = OrderedDict()
    current = None
    base = os.path.basename(path)
    side = "server" if base.startswith("srv_") else "client"
    impl = re.sub(r"^(srv|cli)_|\.log$", "", base)
    for line in open(path, encoding="utf-8", errors="replace"):
        m = re.match(r"----- \[(?:server|client) (\S+)\] tls13_peer (?:client|server): (\S+), (?:client|server) share: (\S+) \(repetition (\d+)\)", line)
        if m:
            key = (side, impl, m.group(2), m.group(3))
            current = cases.setdefault(key, {"seen": [], "strace": set()})
            current["seen"].append(None)
            continue
        if current is None:
            continue
        # what the test peer saw: the tls13_peer client (server side) or the tls13_peer server (client side)
        test_side = "  client|" if side == "server" else "  tls13_peer server|"
        if "RESULT" in line and line.startswith(test_side):
            current["seen"][-1] = short(line.split("RESULT", 1)[1])
        m = re.search(r'(?:server|client) strace\|.*"(?:[^"]*?)\\x15\\x03\\x0[13]\\x00\\x02\\x(\w\w)\\x(\w\w)', line)
        if m:
            current["strace"].add("%s %s (%s)" % (m.group(1), m.group(2), ALERTS.get(m.group(2), "?")))
    return cases


def assess(side, group, defect, seen, strace):
    if defect == "normal":
        return "control: ok" if all(v == "handshake complete" for v in seen) else "CONTROL FAILED"
    if group not in HYBRIDS:
        return "classical control"
    if defect == "ecdhe_06":
        return "informational (not fixed by the standard)"
    if all(v and "illegal_parameter" in v for v in seen):
        return "conforms"
    if any(v == "handshake complete" or (v and "instead of aborting" in v and "HelloRetry" not in v) for v in seen):
        return "DOES NOT ABORT (MUST)"
    if any(v and "continued and encrypted" in v for v in seen):
        return "DOES NOT ABORT: continued with another secret (MUST)"
    if any(v and "HelloRetryRequest" in v for v in seen):
        return "HelloRetryRequest instead of aborting (MUST)"
    if any(v and v.startswith("alert") for v in seen):
        return "wrong alert (MUST)"
    if all(v in ("closed without alert", "no answer", None) for v in seen):
        return "aborts without alert / no answer (SHOULD)"
    return "review"


def impl_summary(directory, impl):
    """{(side, group, case): (what tls13_peer saw, strace alerts)} from the two logs of <impl>."""
    out = {}
    for prefix in ("srv", "cli"):
        path = os.path.join(directory, "%s_%s.log" % (prefix, impl))
        if not os.path.exists(path):
            continue
        for (s, _i, g, d), c in read_log(path).items():
            out[(s, g, d)] = ("; ".join(sorted(set(str(v) for v in c["seen"]))), ", ".join(sorted(c["strace"])) or "—")
    return out


def compare(directory, a, b):
    """Cases in which <a> and <b> behave differently (same script, same cases)."""
    ra, rb = impl_summary(directory, a), impl_summary(directory, b)
    print("| Side | Group | Case | %s | %s |" % (a, b))
    print("|---|---|---|---|---|")
    n = 0
    common = sorted(set(ra) & set(rb))
    for k in common:
        if ra[k] != rb[k]:
            n += 1
            print("| %s | %s | %s | %s | %s |" % (k + (" / ".join(ra[k]), " / ".join(rb[k]))))
    only = sorted(set(ra) ^ set(rb))
    print("\n%d different cases out of %d in common; %d cases tested in only one of the two (groups the other lacks: %s)"
          % (n, len(common), len(only), ", ".join(sorted(set(k[1] for k in only))) or "none"))


def main():
    if sys.argv[1] == "--compare":
        compare(sys.argv[2], sys.argv[3], sys.argv[4])
        return
    paths = sys.argv[2:] or sorted(os.path.join(sys.argv[1], f) for f in os.listdir(sys.argv[1])
                                   if re.match(r"(srv|cli)_.*\.log$", f))
    print("| Side under test | Impl. | Group | Case | Repetitions (what tls13_peer saw) | Alert written (strace) | Assessment |")
    print("|---|---|---|---|---|---|---|")
    for path in paths:
        for (side, impl, group, defect), c in read_log(path).items():
            seen = c["seen"]
            summary = "; ".join(sorted(set(str(v) for v in seen))) + " (x%d)" % len(seen)
            print("| %s | %s | %s | %s | %s | %s | %s |" % (side, impl, group, defect, summary,
                                                       ", ".join(sorted(c["strace"])) or "—",
                                                       assess(side, group, defect, seen, c["strace"])))


if __name__ == "__main__":
    main()
