#!/usr/bin/env python3
"""Check that the dashboard and alert rules only use metrics the code exports.

Sources of truth: metric name literals in non-test Go files, plus the
paqet_kcp_* names (derived at run time from kcp-go) in recorded scrapes.
Pass another checkout as the first argument to check against its source.
Also rejects dashboards or rules that reference per-customer labels.
"""
import glob
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
SRC = pathlib.Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT
# On dev/core, not merged here yet. Remove this set after the merge.
PENDING = {
    "paqet_account_up_bytes_total", "paqet_account_down_bytes_total",
    "paqet_account_quota_rejections_total", "paqet_account_state_flush_failures_total",
    "paqet_tls_handshake_failures_total", "paqet_tls_handshake_rejected_total",
}
NAME = re.compile(r"\bpaqet_[a-z0-9_]+")
FORBIDDEN = re.compile(r"\b(account|account_id|token|client_ip|remote_addr|destination)\s*(=~|!~|!=|=)")

exported = set()
for f in [*SRC.glob("internal/**/*.go"), *SRC.glob("cmd/**/*.go")]:
    if not f.name.endswith("_test.go"):
        exported |= set(re.findall(r'["\s](paqet_[a-z0-9_]*[a-z0-9])(?=["\s])', f.read_text()))
for f in glob.glob(str(SRC / "docs/bench/*/metrics-scrape/*.txt")):
    exported |= set(re.findall(r"^(paqet_kcp_[a-z0-9_]+)", pathlib.Path(f).read_text(), re.M))
if not exported:
    sys.exit("no exported metrics found; run from a full checkout")


def exprs(node):
    if isinstance(node, dict):
        for k, v in node.items():
            if k in ("expr", "query") and isinstance(v, str):
                yield v
            else:
                yield from exprs(v)
    elif isinstance(node, list):
        for v in node:
            yield from exprs(v)


checked = {}
dash = ROOT / "deploy/grafana/paqet-transport.json"
checked[dash] = list(exprs(json.loads(dash.read_text())))
rules = ROOT / "deploy/prometheus/paqet-alerts.yml"
checked[rules] = re.findall(r"^\s+expr: (.+)$", rules.read_text(), re.M)

bad, used = [], set()
for path, es in checked.items():
    for e in es:
        names = set(NAME.findall(e))
        used |= names
        bad += [f"{path.name}: unknown metric {n}" for n in sorted(names - exported - PENDING)]
        if FORBIDDEN.search(e):
            bad.append(f"{path.name}: per-customer label in {e}")
print(f"{len(exported)} exported, {len(used)} used, {sum(map(len, checked.values()))} expressions")
print("pending dev/core:", " ".join(sorted((used & PENDING) - exported)) or "none")
print("exported but unused:", " ".join(sorted(n for n in exported - used if not n.startswith("paqet_kcp_"))) or "none")
if bad:
    sys.exit("\n".join(bad))
