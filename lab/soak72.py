#!/usr/bin/env python3
"""Soak workload, sampling, fault rotation and verdict. Started by soak72.sh, which verifies the artifact first.

Four accounts, one client process each with two transport connections, over 90 ms / 0.2% loss / 100 Mbit/s. Every cycle runs
downloads, uploads and many short streams with checksums, injects one fault under load, checks that a clean transfer works
again, and then goes quiet to record what the processes hold on to when nothing is happening."""
import collections, csv, json, os, shutil, signal, statistics as st, subprocess, sys, threading, time

import labnet
from labnet import Lab, Link, binary, describe, log, recovery, scrape

REQUIRED_H = 72.0
PENDING = "72 h soak: PENDING — EXPLICITLY DEFERRED BY OWNER"
# Criteria, fixed before the run.
MAX_RECOVERY_S = 30.0       # after an outage or link loss that is shorter than the keepalive timeout
MAX_REDIAL_S = 75.0         # after a process restart or a longer outage: documented detection time of 30 to 60 s, plus the redial
REDIAL = ("server-kill", "server-term", "client-kill", "outage-60s")
MAX_RSS_MB = 512            # each process
GROWTH = {"goroutines": 10, "fds": 10, "rss_mb": 48}         # quiet state, last third against first third of the longest uninterrupted segment
SLOPE_H = {"goroutines": 0.5, "fds": 0.5, "rss_mb": 1.0}     # per hour; judged only with at least 6 h of one process
CLIENTS = 4
# Process restarts end a leak-observation segment, so they come first and then only once a day.
RESTARTS = ["server-kill", "server-term", "client-kill"]
FAULTS = ["outage-5s", "link-down-4s", "outage-20s", "loss-5pct-20s", "outage-60s", "idle"]


def jl(path, obj):
    with open(path, "a") as f: f.write(json.dumps(obj) + "\n")


class Abort(Exception): pass


class Soak:
    def __init__(self, hours, out):
        self.hours, self.out, self.bounded = hours, out, hours < REQUIRED_H
        self.t0, self.stopping, self.cycle = time.time(), False, 0
        self.load_s, self.quiet_s, self.idle_s = (20, 65, 60) if self.bounded else (90, 70, 600)
        self.expect_dead = False

    def ev(self, event, **kw):
        jl(f"{self.out}/events.jsonl", {"t": round(time.time(), 2), "h": round((time.time() - self.t0) / 3600, 3), "cycle": self.cycle, "event": event, **kw}); log(event, kw)

    def left(self): return self.hours * 3600 - (time.time() - self.t0)

    def run(self):
        def stop(*_): self.stopping = True
        signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)
        open(f"{self.out}/driver.pid", "w").write(str(os.getpid()))
        b = binary("soak")
        json.dump({"t0": self.t0, "hours": self.hours, "binary": describe(b), "kernel": os.uname().release, "cpus": os.cpu_count(), "clients": CLIENTS,
                   "load_s": self.load_s, "criteria": {"max_recovery_s": MAX_RECOVERY_S, "max_redial_s": MAX_REDIAL_S, "max_rss_mb": MAX_RSS_MB, "growth": GROWTH, "slope_per_h": SLOPE_H}},
                  open(f"{self.out}/start.json", "w"), indent=1)
        end = "ABORTED"
        try:
            with Lab(Link(rtt=90, loss=0.2, mbps=100, jitter=1), f"{self.out}/logs") as self.lab:
                kcp = {"key": self.lab.key, "block": "aes-128-gcm"}
                self.lab.start_server(b, accounts=CLIENTS, extra={"transport": {"protocol": "kcp", "kcp": {**kcp, "replay_guard": True}}})
                self.lab.start_clients(b, CLIENTS, 2, True, extra={"transport": {"protocol": "kcp", "conn": 2, "connect_ack": True, "kcp": kcp}})
                self.ev("START")
                threading.Thread(target=self.sampler, daemon=True).start()
                while not self.stopping and self.left() > 0:
                    self.cycle += 1
                    self.one_cycle(self.pick())
                end = "INTERRUPTED" if self.stopping else "FINISHED"
        except Abort as e: self.ev("ABORT", reason=str(e))
        except Exception as e: self.ev("HARNESS_ERROR", reason=repr(e)[-800:])
        self.ev(end)
        return 0 if end == "FINISHED" else 1

    def pick(self):
        n, k = self.cycle - 1, len(RESTARTS)
        if n < k: return RESTARTS[n]
        day = int((time.time() - self.t0) / 86400)
        if day > getattr(self, "day", 0): self.day = day; return RESTARTS[day % k]
        return FAULTS[(n - k) % len(FAULTS)]

    # ---------------------------------------------------------------- load
    def load(self, label, secs=None, fault=False, **kw):
        o = dict(dir="down", conns=4, size=2 << 20, repeat=0, timeout="90s"); o.update(kw)
        args = [x for k, v in o.items() for x in (f"-{k}", v)] + (["-dur", f"{secs}s"] if secs else [])
        ts = [self.lab.tool("fetch", *args, client=i) for i in range(CLIENTS)]
        def done():
            for i, t in enumerate(ts):
                r = self.lab.finish(t, 600)
                jl(f"{self.out}/load.jsonl", {"t": round(time.time()), "cycle": self.cycle, "label": label, "client": i, "under_fault": fault, **r})
                if r["checksum_mismatch"]: raise Abort(f"checksum mismatch in {label}")
        return done

    def guard(self):
        if not self.lab.server.alive(): raise Abort("server died: " + self.lab.server.tail(1500))
        for i, c in enumerate(self.lab.clients):
            if not c.alive(): raise Abort(f"client {i} died: " + c.tail(1500))
        if shutil.disk_usage(self.out).free >> 20 < int(os.environ.get("SOAK_MIN_FREE_MB", 1024)): raise Abort("disk budget: too little free space")
        logs = [os.path.join(d, f) for d, _, fs in os.walk(f"{self.out}/logs") for f in fs]
        cap = int(os.environ.get("SOAK_EVIDENCE_MB", 2048)) << 20
        for f in logs:  # keep the first and last part of an oversized log; processes append, so truncating in place is safe
            if os.path.getsize(f) > cap // (2 * len(logs)):
                data = open(f, "rb").read(); keep = cap // (16 * len(logs))
                with open(f, "r+b") as h: h.truncate(0); h.write(data[:keep] + b"\n[... cut by the evidence budget ...]\n" + data[-keep:])
                self.ev("LOG_TRUNCATED", file=os.path.basename(f), bytes=len(data))

    def one_cycle(self, fault):
        self.ev("CYCLE", fault=fault)
        for label, kw in (("down", {}), ("up", {"dir": "up"}), ("many-short", {"conns": 32, "size": 64 << 10})):
            if self.stopping: return
            self.load(label, self.load_s, **kw)(); self.guard()
        self.inject(fault); self.guard()
        self.load("post-fault", repeat=1, conns=2)(); self.guard()
        time.sleep(self.quiet_s)  # longer than the smux keepalive timeout, so departed sessions are gone
        self.quiet(); self.ev("CYCLE_END")

    def inject(self, fault):
        lab = self.lab
        if fault == "idle":
            time.sleep(self.idle_s); self.ev("INJECT", fault=fault, seconds=self.idle_s, recovery_s=0.0); return
        outage = int(fault.split("-")[1][:-1]) if fault.startswith("outage") else 4
        probe = lab.tool("probe", "-dur", f"{outage + 95}s", "-interval", "200ms", "-timeout", "3s")
        done = self.load("under-fault", outage + 80, fault=True, conns=2, size=512 << 10, timeout="45s")
        time.sleep(6); t = time.time()
        if fault == "server-kill": lab.server.stop(); r = time.time(); lab.start_server(**lab.srv_args)
        elif fault == "server-term": lab.server.stop(signal.SIGTERM, 30); r = time.time(); lab.start_server(**lab.srv_args)
        elif fault == "client-kill": lab.clients[0].stop(); r = time.time(); lab.respawn_client(0)
        elif fault == "link-down-4s": lab.set_client_link(False); time.sleep(4); lab.set_client_link(True); r = time.time()
        elif fault == "loss-5pct-20s": lab.set_loss(5); time.sleep(20); lab.set_loss(None); r = time.time()
        else: lab.set_loss(100); time.sleep(outage); lab.set_loss(None); r = time.time()
        p = lab.finish(probe); done()
        self.ev("INJECT", fault=fault, down_s=round(r - t, 2), **recovery(p["probes"], t, r))

    # ---------------------------------------------------------------- sampling
    def procs(self): return [("srv", self.lab.server, "srv", 9101)] + [(f"cli{i}", c, "cli", 9200 + i) for i, c in enumerate(self.lab.clients)]

    def state(self):
        out = []
        for role, p, ns, port in self.procs():
            m = scrape(ns, port)
            out.append({"t": round(time.time()), "role": role, "pid": p.pid, "rss_mb": round((p.status_kb("VmRSS") or 0) / 1024, 1), "hwm_mb": round((p.status_kb("VmHWM") or 0) / 1024, 1),
                        "fds": p.fds(), "goroutines": m.get("paqet_goroutines"), "heap_mb": round(m.get("paqet_heap_alloc_bytes", 0) / 1048576, 2), "cpu_s": p.ticks() / labnet.HZ,
                        "recoveries": m.get("paqet_session_recoveries_total"), "sessions": m.get("paqet_accounts_active_sessions"), "retrans": m.get("paqet_kcp_retrans_segs"), "out": m.get("paqet_kcp_out_segs")})
        return out

    def sampler(self):
        with open(f"{self.out}/samples.csv", "w", newline="") as f:
            w = None
            while True:
                try:
                    for s in self.state():
                        if w is None: w = csv.DictWriter(f, s); w.writeheader()
                        w.writerow(s)
                    f.flush()
                except Exception as e: log("sampler:", repr(e))  # a process may be restarting right now
                time.sleep(15 if self.bounded else 30)

    def quiet(self):
        for s in self.state(): jl(f"{self.out}/quiet.jsonl", {**s, "cycle": self.cycle})


# -------------------------------------------------------------------- report
def slope(xs, ys):
    mx, my = st.mean(xs), st.mean(ys); d = sum((x - mx) ** 2 for x in xs)
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / d if d else 0.0


def report(d):
    rd = lambda n: [json.loads(l) for l in open(f"{d}/{n}")] if os.path.exists(f"{d}/{n}") else []
    s = json.load(open(f"{d}/start.json")); evs, loads, quiet = rd("events.jsonl"), rd("load.jsonl"), rd("quiet.jsonl")
    samples = list(csv.DictReader(open(f"{d}/samples.csv"))) if os.path.exists(f"{d}/samples.csv") else []
    kinds = collections.Counter(e["event"] for e in evs)
    last = evs[-1]["t"] if evs else s["t0"]; elapsed = (last - s["t0"]) / 3600
    crit = []
    clean = [l for l in loads if not l["under_fault"]]
    broken = [l for l in clean if l["fail"]]
    if broken: crit.append(f"{sum(l['fail'] for l in broken)} failed transfers outside faults: " + ", ".join(sorted({f"cycle {l['cycle']} {l['label']}" for l in broken})))
    if not any(l["ok"] for l in clean): crit.append("no successful transfer at all")
    if any(l["checksum_mismatch"] for l in loads): crit.append("checksum mismatch")
    for e in evs:
        if e["event"] in ("ABORT", "HARNESS_ERROR"): crit.append(f"{e['event']}: {e['reason'][:300]}")
        lim = MAX_REDIAL_S if e.get("fault") in REDIAL else MAX_RECOVERY_S
        if e["event"] == "INJECT" and (e["recovery_s"] is None or e["recovery_s"] > lim): crit.append(f"cycle {e['cycle']} {e['fault']}: recovery {e['recovery_s']} s, limit {lim} s")
    o = ["# Soak report", "", f"- artifact: commit `{s['binary']['commit']}`, sha256 `{s['binary']['sha256']}`", f"- machine: kernel {s['kernel']}, {s['cpus']} vCPU; {s['clients']} accounts, 2 connections each, 90 ms / 0.2% / 100 Mbit/s",
         f"- configured {s['hours']:.2f} h, observed {elapsed:.2f} h, {kinds['CYCLE_END']} complete cycles, {len(samples)} samples", ""]
    tot = lambda ls, k: sum(l[k] for l in ls)
    o += ["| load | transfers ok | failed | GiB verified | median goodput per client Mbit/s |", "|---|---|---|---|---|"]
    for lab in dict.fromkeys(l["label"] for l in loads):
        ls = [l for l in loads if l["label"] == lab]
        o.append(f"| {lab}{' (failures expected)' if ls[0]['under_fault'] else ''} | {tot(ls,'ok')} | {tot(ls,'fail')} | {tot(ls,'bytes')/2**30:.2f} | {st.median(l['goodput_mbps'] for l in ls):.2f} |")
    o += ["", "| cycle | fault | down s | recovery s | last failing probe after restore s |", "|---|---|---|---|---|"]
    o += [f"| {e['cycle']} | {e['fault']} | {e.get('down_s', '')} | {e['recovery_s']} | {e.get('last_fail_s', '')} |" for e in evs if e["event"] == "INJECT"]
    o += ["", "Quiet state (nothing in flight), longest uninterrupted life of each process:", "", "| process | hours | points | metric | first third | last third | trend per hour | peak |", "|---|---|---|---|---|---|---|---|"]
    for role in dict.fromkeys(q["role"] for q in quiet):
        segs = {}
        for q in quiet:
            if q["role"] == role: segs.setdefault(q["pid"], []).append(q)
        seg = max(segs.values(), key=lambda x: x[-1]["t"] - x[0]["t"]); h = (seg[-1]["t"] - seg[0]["t"]) / 3600
        for k in ("rss_mb", "goroutines", "fds"):
            pts = [q for q in seg if q[k] is not None]
            if len(pts) < 3: o.append(f"| {role} | {h:.2f} | {len(pts)} | {k} | too few points | | | |"); continue
            n = len(pts) // 3; a, b = (st.median(q[k] for q in x) for x in (pts[:n], pts[-n:])); sl = slope([q["t"] / 3600 for q in pts], [q[k] for q in pts])
            peak = max(float(x["hwm_mb" if k == "rss_mb" else k] or 0) for x in samples if x["role"] == role)
            o.append(f"| {role} | {h:.2f} | {len(pts)} | {k} | {a:g} | {b:g} | {sl:+.2f} | {peak:g} |")
            if b - a > GROWTH[k]: crit.append(f"{role} {k} grew from {a:g} to {b:g} between quiet points")
            if h >= 6 and sl > SLOPE_H[k]: crit.append(f"{role} {k} trend {sl:+.2f}/h over {h:.1f} h")
            if k == "rss_mb" and peak > MAX_RSS_MB: crit.append(f"{role} peak RSS {peak:g} MB above {MAX_RSS_MB}")
    finished = kinds["FINISHED"] and not kinds["ABORT"] and not kinds["HARNESS_ERROR"]
    if not finished: verdict = "INTERRUPTED: not a pass" if kinds["INTERRUPTED"] else "FAIL" if crit else "RUNNING: no verdict yet"
    elif crit: verdict = "FAIL"
    elif s["hours"] >= REQUIRED_H and elapsed >= REQUIRED_H: verdict = "PASS: all criteria met over the full 72 h"
    else: verdict = f"PRELIMINARY RUN OK: criteria met over {elapsed:.2f} h. This is not a 72 h soak and says nothing about slow leaks."
    o += ["", "Findings:", *([f"- {c}" for c in crit] or ["- none"]), "", f"**Verdict: {verdict}**"]
    if elapsed < REQUIRED_H: o += ["", f"**{PENDING}**"]
    print("\n".join(o))
    return 0 if finished and not crit else 1


if __name__ == "__main__":
    a = sys.argv[1:]
    if a[0] == "report": sys.exit(report(a[1]))
    o = dict(zip(a[1::2], a[2::2])); sys.exit(Soak(float(o["--hours"]), o["--out"]).run())
