#!/usr/bin/env python3
"""table.py · summarises the logs of run.sh: one row per implementation, side, method and defect, with the result
of each repetition and the reading against the standard.

  python table.py <log> [<log> ...]

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import re
import sys

HDR = re.compile(r"^----- \[([^,]+), (client|server) under test\] (\S+), test (?:server|client) defect: (\S+) \(repetition (\d+)\)")
RES = re.compile(r"^  peer\| \[ *[0-9.]+ s\] RESULT: (.*)$")


def short(r):
    if r.startswith("ACCEPTS_NEWKEYS"):
        return "ACCEPTS"
    if r.startswith("SENDS_REPLY and NEWKEYS"):
        return "ACCEPTS" + ("" if "signature verified" in r else "(signature does not verify)")
    if r.startswith("SENDS_REPLY"):
        m = re.search(r"; then (.*)$", r)
        return "REPLY→" + (short(m.group(1)) if m else "?")
    m = re.match(r"DISCONNECT reason=(\d+) \(([^)]*)\) «(.*?)»", r)
    if m:
        return "DISC %s «%s»" % (m.group(1), m.group(3)[:50])
    if r.startswith("CLOSES_WITHOUT_MESSAGE"):
        m = re.search(r"\((FIN|RST)", r)
        return "CLOSES(%s)" % (m.group(1) if m else "?")
    if r.startswith("NO_RESPONSE"):
        return "WAITS"
    if r.startswith("NOT_NEGOTIATED"):
        return "NOT_NEGOTIATED"
    return r[:60]


def reading(defect, res):
    """Against RFC 10042 §2.1 / RFC 8731 §3 / RFC 9941 §3 / RFC 5656 §4."""
    if res == "NOT_NEGOTIATED":
        return "—"
    if defect == "normal":
        return "control ok" if res == "ACCEPTS" else "CONTROL FAILED"
    if defect == "cl_compressed":
        return "not fixed (compression: MAY)"
    if res.startswith("ACCEPTS") or res.startswith("REPLY"):
        return "DOES NOT ABORT"
    if res.startswith("DISC 3 "):
        return "conforms"
    if res.startswith("DISC"):
        return "aborts; reason other than 3"
    if res.startswith("CLOSES"):
        return "aborts without DISCONNECT"
    if res == "WAITS":
        return "neither aborts nor continues"
    return "?"


def main():
    rows = {}
    order = []
    for f in sys.argv[1:]:
        key = None
        for line in open(f, encoding="utf-8", errors="replace"):
            m = HDR.match(line)
            if m:
                impl, side, met, df, rep = m.groups()
                key = (impl, side, met, df)
                if key not in rows:
                    rows[key] = {}
                    order.append(key)
                current_rep = rep
                continue
            m = RES.match(line)
            if m and key:
                rows[key][current_rep] = short(m.group(1))
    print("%-14s %-9s %-26s %-14s %-40s %-40s %s" % ("impl", "side", "method", "defect", "repetition 1", "repetition 2", "reading"))
    for k in order:
        r = rows[k]
        r1, r2 = r.get("1", "-"), r.get("2", "-")
        rd = reading(k[3], r1)
        if r2 != "-" and r2 != r1:
            rd += " · DIFFERS BETWEEN REPETITIONS"
        print("%-14s %-9s %-26s %-14s %-40s %-40s %s" % (k[0], k[1], k[2], k[3], r1, r2, rd))


if __name__ == "__main__":
    main()
