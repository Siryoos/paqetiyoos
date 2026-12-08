#!/usr/bin/env python3
"""Aggregate results.jsonl: median [min-max] goodput and CPU-seconds per Gbit by label|rtt|loss|dir.
usage: report.py results.jsonl [baseline_label]  (adds % delta vs baseline label when given)"""
import json, sys, statistics as st, collections
rows = collections.defaultdict(list)
for l in open(sys.argv[1]):
    try: r = json.loads(l)
    except Exception: continue
    parts = r["label"].split("|")
    lab, rest = parts[0], tuple(parts[1:-1])
    r["fail_total"] = r["fail"]
    rows[(rest, lab)].append(r)
base = sys.argv[2] if len(sys.argv) > 2 else None
labs = sorted({k[1] for k in rows})
cells = sorted({k[0] for k in rows}, key=lambda c: (c[3 - 1] if False else c))
def f(x): return f"{x:.1f}"
for cell in sorted({k[0] for k in rows}):
    print("  ".join(cell))
    b = rows.get((cell, base))
    bg = st.median(r["goodput_mbps"] for r in b) if b else None
    for lab in labs:
        rs = rows.get((cell, lab))
        if not rs: continue
        g = [r["goodput_mbps"] for r in rs]
        cpu = [(r["cli_cpu_s_per_gbit"] or 0) + (r["srv_cpu_s_per_gbit"] or 0) for r in rs]
        fails = sum(r["fail"] for r in rs)
        d = f" ({(st.median(g)/bg-1)*100:+.0f}%)" if bg and lab != base else ""
        print(f"    {lab:22s} {f(st.median(g)):>7s} Mbps [{f(min(g))}-{f(max(g))}]{d}  cpu {f(st.median(cpu))} s/Gbit  fail={fails} n={len(rs)}")
