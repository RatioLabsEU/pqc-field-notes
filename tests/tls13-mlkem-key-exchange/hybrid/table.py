#!/usr/bin/env python3
"""Hybrid key exchange tests · summarises the logs: tlsfuzzer (per round), our own cases (category stable across
rounds) and the client side. Usage: python table.py <logs_dir> impl1 impl2 ...

Copyright 2026 RatioLabs (https://www.ratiolabs.eu). Licensed under the Apache License, Version 2.0.
"""
import json
import re
import sys
from collections import defaultdict, OrderedDict

d = sys.argv[1]
impls = sys.argv[2:]

SHORT = {"CONFORMS": "ok", "MUST": "MUST", "MUST_ALERT": "MUST-alert", "SHOULD": "SHOULD", "FREE": "free",
         "NOT_APPLICABLE": "n/a", "OUR_SIDE": "ERR-ours", "REVIEW": "review"}

print("== tlsfuzzer")
for i in impls:
    try:
        txt = open("%s/%s.log" % (d, i), encoding="utf-8").read()
    except FileNotFoundError:
        print("%-15s no log" % i)
        continue
    for block in re.split(r"(?m)^== ", txt)[1:]:
        if not block.startswith("tlsfuzzer"):
            continue
        head = block.splitlines()[0]
        tot = re.search(r"(?m)^TOTAL: (\d+)", block)
        pas = re.search(r"(?m)^PASS: (\d+)", block)
        fal = re.search(r"(?m)^FAIL: (\d+)", block)
        failed = re.findall(r"(?m)^\t'(.+)'$", block)
        print("%-15s %-60s total %s pass %s fail %s %s" % (
            i, head[:60], tot and tot.group(1), pas and pas.group(1), fal and fal.group(1),
            ("FAILING: " + "; ".join(failed)) if failed else ""))

print("\n== own cases (category; '!' if it changes between rounds)")
res = OrderedDict()
detail = defaultdict(dict)
for i in impls:
    try:
        for line in open("%s/%s.jsonl" % (d, i), encoding="utf-8"):
            o = json.loads(line)
            k = (o["group"], o["case"])
            res.setdefault(k, {}).setdefault(i, []).append(o["category"])
            detail[k].setdefault(i, set()).add(o["verdict"])
    except FileNotFoundError:
        pass
print("%-20s %-40s " % ("group", "case") + " ".join("%-12s" % i[:12] for i in impls))
for k, per in res.items():
    cells = []
    for i in impls:
        c = per.get(i)
        if not c:
            cells.append("-")
        else:
            s = SHORT.get(c[0], c[0])
            if len(set(c)) > 1:
                s = "!" + "/".join(SHORT.get(x, x) for x in sorted(set(c)))
            cells.append(s)
    print("%-20s %-40s " % (k[0][:20], k[1][:40]) + " ".join("%-12s" % c for c in cells))

print("\n== detail of what is not 'ok'")
for k, per in res.items():
    for i in impls:
        c = per.get(i)
        if c and (set(c) != {"CONFORMS"}):
            print("%-15s %-20s %-40s %s" % (i, k[0], k[1], " | ".join(sorted(detail[k][i]))))

print("\n== client side")
for i in impls:
    try:
        txt = open("%s/%s.log" % (d, i), encoding="utf-8").read()
    except FileNotFoundError:
        continue
    if "CLIENT SIDE" not in txt:
        print("%-15s no client tests" % i)
        continue
    agg = defaultdict(list)
    for m in re.finditer(r"(?m)^-- \[(\S+)\] (\S+) rep (\d+): bad_server: (.*?); client exited with (\d+)$", txt):
        g, case, rep, r, rc = m.groups()
        r = re.sub(r"^\S+ \S+: ", "", r)
        agg[(g, case)].append(r)
    for (g, case), rs in agg.items():
        mark = "" if len(set(rs)) == 1 else "  !! DIFFERS BETWEEN REPETITIONS"
        print("%-15s %-20s %-14s %s%s" % (i, g, case, " | ".join(sorted(set(rs))), mark))
