#!/usr/bin/env python3
"""Old and new releases must talk to each other with the default configuration. usage: sudo interop.py OUT_DIR
Every pair moves verified data in both directions over 40 ms / 0.5% loss; any missing or failed row fails the run."""
import json, os, sys, time

from labnet import Lab, Link, binary, describe

out = sys.argv[1]; os.makedirs(out, exist_ok=True)
PAIRS = [(c, s) for old in ("base", "prev") for c, s in ((old, "new"), ("new", old))] + [("new", "new")]
CONNS, SIZE = 4, 4 << 20
print(json.dumps({b: describe(binary(b)) for b in ("base", "prev", "new")}, indent=1))
bad = 0
with open(f"{out}/interop.jsonl", "w") as f:
    for c, s in PAIRS:
        for d in ("up", "down"):
            row = {"client": c, "server": s, "dir": d, "pass": False}
            try:
                with Lab(Link(40, 0.5, 100), f"{out}/logs/{c}-to-{s}-{d}") as lab:
                    lab.start_server(binary(s)); lab.start_clients(binary(c))
                    r = lab.finish(lab.tool("fetch", "-dir", d, "-size", SIZE, "-conns", CONNS, "-repeat", 1))
                    row.update(r)
                    # outlive two rounds of keepalives and health pings: a peer that rejects those would drop the session now
                    time.sleep(12)
                    again = lab.finish(lab.tool("fetch", "-dir", d, "-size", 1 << 20, "-conns", 1, "-repeat", 1))
                    row["after_idle_ok"] = again["ok"]
                    row["pass"] = r["ok"] == CONNS and r["fail"] == 0 and r["bytes"] == CONNS * SIZE and again["ok"] == 1
            except Exception as e: row["error"] = repr(e)[-600:]
            bad += not row["pass"]
            f.write(json.dumps(row) + "\n"); f.flush()
            print("PASS" if row["pass"] else "FAIL", json.dumps(row), flush=True)
sys.exit(1 if bad else 0)
