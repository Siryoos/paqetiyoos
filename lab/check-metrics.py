#!/usr/bin/env python3
"""check-metrics.py <metrics.txt>... : every paqet_* series referenced by the dashboard and alert rules must be exposed by at least one scrape."""
import re, sys, json
have = set()
for f in sys.argv[1:]:
    for l in open(f):
        m = re.match(r'^(paqet_[a-z0-9_]+)', l)
        if m: have.add(m.group(1))
need = set()
for f in ("deploy/grafana/paqet-transport.json", "deploy/prometheus/paqet-alerts.yml"):
    need |= set(re.findall(r'paqet_[a-z0-9_]+', open(f).read()))
need = {n for n in need if n != "paqet_transport"}
missing = sorted(need - have)
print(f"referenced={len(need)} exposed={len(have)} missing={len(missing)}")
for m in missing: print("  MISSING", m)
sys.exit(1 if missing else 0)
