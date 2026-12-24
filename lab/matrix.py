#!/usr/bin/env python3
"""Representative performance and recovery matrix: every cell runs on every build, interleaved, on one machine.

  sudo matrix.py run --set smoke|full [--shard i/n] [--cells name,name] [--reps N] --out DIR
  matrix.py report DIR [DIR...]        markdown summary on stdout, summary.json next to the first results file
  matrix.py list --set full

A cell moves a fixed, checksummed volume (not a fixed time), so its goodput always covers complete, verified transfers.
Numbers from shared runners compare builds with each other. They are not a capacity statement."""
import argparse, json, math, os, platform, signal, statistics as st, sys, threading, time

import labnet
from labnet import Lab, Link, Proc, binary, describe, jain, log, recovery, scrape

BUILDS = ["base", "prev", "new"]  # master 625b549, 1.0.0 record 08cb80b, the tree under test
# The tree under test with other window settings on both ends. autownd never goes below the configured windows, so with the
# default windows (1024) a low target changes nothing; the "low floor" variant is the one in which it can act.
VARIANTS = {"new-wnd128": {"sndwnd": 128, "rcvwnd": 128}, "new-autownd1": {"autownd_mbps": 1},
            "new-autownd1-lowfloor": {"autownd_mbps": 1, "sndwnd": 32, "rcvwnd": 128}, "new-adaptive": {"adaptive_sndwnd": True}}
WINDOW = 1024 * 1300  # default KCP window in payload bytes


def cell(name, rtt, loss, mbps, dir="down", streams=1, clients=1, conn=1, secs=10, size=None, queue_packets=None, queue_ms=200,
         jitter=0, account=False, heavy=None, fault=None, fault_s=0, op_timeout=300, sets=("full",), reps=None, variants=()):
    c = dict(locals()); c["sets"], c["variants"] = list(sets), list(variants) or BUILDS
    return c


CELLS = [
    # throughput, streams, direction, window-limited paths
    cell("base-100m", 20, 0, 100, sets=("smoke", "full")),
    cell("fast-down", 20, 0, 500, streams=8),
    cell("fast-up", 20, 0, 500, "up", streams=8),
    cell("narrow-bidir", 20, 0, 10, "both", streams=4),
    cell("wan-down", 100, 1, 100, streams=8),
    cell("wan-up", 100, 1, 100, "up", streams=8, sets=("smoke", "full")),
    cell("wan-bidir-64", 100, 1, 100, "both", streams=64),
    cell("lossy-200", 200, 2, 50, streams=16),
    cell("lossy-200-conn4", 200, 2, 50, streams=16, conn=4),
    cell("sat-800", 800, 0, 50, streams=4),
    cell("sat-800-lossy-up", 800, 5, 10, "up", streams=4),
    cell("bad-400-bidir", 400, 5, 10, "both", streams=8),
    cell("streams-128-up", 50, 0.2, 100, "up", streams=128),
    cell("streams-512", 50, 0.2, 100, streams=512, sets=("smoke", "full")),
    # accounts: one client process each. Builds without accounts run the same number of anonymous clients.
    cell("accounts-10", 50, 0.2, 100, streams=2, clients=10, account=True, sets=("smoke", "full")),
    cell("accounts-10-one-heavy", 50, 0.2, 100, streams=1, clients=10, account=True, heavy=32),
    cell("accounts-100", 50, 0.2, 100, streams=1, clients=100, account=True),
    # recovery
    cell("server-kill", 50, 0.2, 50, streams=4, fault="server-kill", fault_s=2, sets=("smoke", "full")),
    cell("client-kill", 50, 0.2, 50, streams=4, fault="client-kill"),
    cell("blackhole-5s", 50, 0.2, 50, streams=4, fault="blackhole", fault_s=5),
    cell("blackhole-20s", 50, 0.2, 50, streams=4, fault="blackhole", fault_s=20),
    cell("link-down-4s", 50, 0.2, 50, streams=4, fault="link-down", fault_s=4),
    # The cell that failed early in the 2026-12-08/09 campaigns. "deep" repeats the old set-up: netem limit 3000 packets,
    # which is about half a minute of buffer at 1 Mbit/s. "200ms" has a realistic bottleneck buffer.
    cell("slow-400-5-1-down-deep", 400, 5, 1, "down", streams=2, size=2 << 20, queue_packets=3000, jitter=5, sets=("smoke", "slow"), reps=3),
    cell("slow-400-5-1-up-deep", 400, 5, 1, "up", streams=2, size=2 << 20, queue_packets=3000, jitter=5, sets=("slow",), reps=3),
    cell("slow-400-5-1-down-200ms", 400, 5, 1, "down", streams=2, size=2 << 20, jitter=5, sets=("slow",), reps=3),
    cell("slow-400-5-1-up-200ms", 400, 5, 1, "up", streams=2, size=2 << 20, jitter=5, sets=("slow",), reps=3),
    # Is the deep-queue failure caused by the amount of data one session keeps queued? Same cell, smaller windows.
    # Run of 2026-12-24 (51610980672), down: 128 segments 8/8, autownd with a low floor 8/8, default window 4/8, master 5/8, 1.0.0 0/8.
    # `base` is master, `new` the default window of this tree.
    *(cell(f"window-400-5-1-{d}-deep", 400, 5, 1, d, streams=2, size=2 << 20, queue_packets=3000, jitter=5, sets=("window-slow",), reps=2,
           variants=("base", "new", "new-wnd128", "new-adaptive")) for d in ("down", "up")),
    # What the window settings cost where the path is good. The adaptive window limits the sender, so both directions count.
    *(cell(f"window-{n}-{d}", rtt, loss, mbps, d, streams=8, sets=("window-fast",), reps=4, variants=("prev", "new", "new-wnd128", "new-adaptive"))
      for n, rtt, loss, mbps in (("fast", 20, 0, 500), ("wan", 100, 1, 100)) for d in ("down", "up")),
]


def volume(c):
    """Bytes per stream: about `secs` seconds at 60% of what link and window allow, at least 16 KiB."""
    if c["size"]: return c["size"]
    window = WINDOW * 8 / (c["rtt"] / 1000) * c["conn"] * c["clients"]
    rate = min(c["mbps"] * 1e6, window)
    return max(16 << 10, int(rate * 0.6 / 8 * c["secs"] / (c["streams"] * c["clients"])))


class Sampler:
    """Peaks over the run. /proc covers every build; goroutines only exist where the build has a metrics endpoint."""
    def __init__(self, lab): self.lab, self.stop, self.max = lab, threading.Event(), {}; self.t = threading.Thread(target=self.run); self.t.start()

    def run(self):
        while not self.stop.wait(1.0):
            for role, p, ns, port in (("srv", self.lab.server, "srv", 9101), ("cli", self.lab.clients[0], "cli", 9200)):
                m = scrape(ns, port)
                for k, v in ((f"{role}_fds", p.fds()), (f"{role}_goroutines", m.get("paqet_goroutines"))):
                    if v is not None: self.max[k] = max(self.max.get(k, 0), v)

    def finish(self): self.stop.set(); self.t.join(); return self.max


def transfers(lab, c, size, dur=None):
    ts = []
    for i in range(c["clients"]):
        n = c["heavy"] if c["heavy"] and i == 0 else c["streams"]
        for d in (("down", "up") if c["dir"] == "both" else (c["dir"],)):
            how = ("-repeat", 0, "-dur", f"{dur}s") if dur else ("-repeat", 1)
            ts.append((i, d, lab.tool("fetch", "-dir", d, "-size", size, "-conns", n, "-timeout", f"{60 if dur else c['op_timeout']}s", *how, client=i)))
    return ts


def run_cell(c, variant, rep, out):
    build, kcp, name = "new" if variant in VARIANTS else variant, VARIANTS.get(variant, {}), c["name"]
    path = binary(build)
    account = c["account"] and build == "new"
    link = Link(c["rtt"], c["loss"], c["mbps"], c["jitter"], c["queue_ms"], c["queue_packets"])
    size = volume(c)
    r = {"cell": name, "build": variant, "kcp": kcp, "rep": rep, "identity": "account" if account else "anonymous", "status": "ok",
         "netem_limit_packets": link.limit, "bytes_per_stream": size,
         "window_limited": WINDOW * 8 / (c["rtt"] / 1000) * c["conn"] * c["clients"] < c["mbps"] * 1e6,
         **{k: c[k] for k in ("rtt", "loss", "mbps", "jitter", "dir", "streams", "clients", "conn", "heavy", "fault", "fault_s")}}
    logs = f"{out}/logs/{name}.{variant}.{rep}"
    with Lab(link, logs, kcp) as lab:
        try:
            lab.start_server(path, accounts=c["clients"] if account else 0, log="info" if c["mbps"] == 1 else "warn")
            r["client_start_s"] = round(lab.start_clients(path, c["clients"], c["conn"], account, log="info" if c["mbps"] == 1 else "warn"), 2)
        except RuntimeError as e:
            r.update(status="setup-failed", error=str(e)[-600:]); return r
        idle = lab.finish(lab.tool("probe", "-dur", f"{max(2, c['rtt'] * 6 / 1000)}s", "-interval", "250ms", "-timeout", "15s"))
        r["idle_latency_p50_ms"] = round(idle["p50_ms"], 1)
        m0, cm0, d0 = scrape("srv", 9101), scrape("cli", 9200), lab.shaper_drops()
        procs = [lab.server, *lab.clients]
        t0 = [p.ticks() for p in procs]
        smp = Sampler(lab)
        if c["fault"]: fault_run(lab, c, r)
        else: load_run(lab, c, r, size)
        peak = smp.finish()
        cpu = [(p.ticks() - a) / labnet.HZ for p, a in zip(procs, t0)]
        r.update({k: peak.get(k) for k in ("srv_fds", "cli_fds", "srv_goroutines", "cli_goroutines")})
        rss = [p.status_kb("VmHWM") for p in lab.clients]
        r["srv_peak_rss_mb"] = round((lab.server.status_kb("VmHWM") or 0) / 1024, 1)
        r["cli_peak_rss_mb"] = round(max(x or 0 for x in rss) / 1024, 1)
        if not c["fault"]:  # a killed process takes its tick count with it
            r["srv_cpu_s"], r["cli_cpu_s"] = round(cpu[0], 2), round(sum(cpu[1:]), 2)
            gbit = r["bytes"] * 8 / 1e9
            r["cpu_s_per_gbit"] = round(sum(cpu) / gbit, 2) if gbit else None
            r["shaper_drops"] = lab.shaper_drops() - d0
            m1 = scrape("srv", 9101)
            if m1 and m0:
                sent, again = (m1.get(k, 0) - m0.get(k, 0) for k in ("paqet_kcp_out_segs", "paqet_kcp_retrans_segs"))
                r["srv_retrans_pct"] = round(100 * again / sent, 1) if sent else None
            cm = scrape("cli", 9200)
            if cm and cm0:  # the sender of an upload
                sent, again = (cm.get(k, 0) - cm0.get(k, 0) for k in ("paqet_kcp_out_segs", "paqet_kcp_retrans_segs"))
                r["cli_retrans_pct"] = round(100 * again / sent, 1) if sent else None
        if r.get("fail") and c["dir"] == "up" and not c["fault"]:  # `bytes` counts an upload only once it is complete and verified
            r["partial_upload_bytes"] = lab.partial_uploads(r["fail"])
        time.sleep(3)
        r["srv_goroutines_after"] = scrape("srv", 9101).get("paqet_goroutines")
        cm1 = scrape("cli", 9200)
        for k in ("paqet_session_recoveries_total", "paqet_session_streams_killed_total"):
            r[k.replace("paqet_", "").replace("_total", "")] = cm1.get(k, 0) - (0 if c["fault"] == "client-kill" else cm0.get(k, 0)) if cm1 else None
        r["processes_alive"] = lab.server.alive() and all(p.alive() for p in lab.clients)
        if not r["processes_alive"]: r.update(status="process-died", error=lab.server.tail(300) + lab.clients[0].tail(300))
    return r


def load_run(lab, c, r, size):
    pr = lab.tool("probe", "-dur", "20m", "-interval", "1s" if c["mbps"] <= 1 else "250ms", "-timeout", "30s")
    ts = transfers(lab, c, size)
    res = [(i, d, lab.finish(t, 1500)) for i, d, t in ts]
    # SIGTERM reaches labtool itself: every wrapper in front of it has exec'ed
    pr.p.send_signal(signal.SIGTERM)
    p = lab.finish(pr)
    secs = max(x["seconds"] for *_, x in res)
    r.update(ok=sum(x["ok"] for *_, x in res), fail=sum(x["fail"] for *_, x in res), checksum_mismatch=sum(x["checksum_mismatch"] for *_, x in res),
             bytes=sum(x["bytes"] for *_, x in res), seconds=round(secs, 2),
             xfer_p50_s=round(st.median(x["xfer_p50_s"] for *_, x in res), 2), xfer_max_s=round(max(x["xfer_max_s"] for *_, x in res), 2),
             latency_p50_ms=round(p["p50_ms"], 1), latency_p95_ms=round(p["p95_ms"], 1), latency_p99_ms=round(p["p99_ms"], 1),
             probe_ok=p["ok"], probe_fail=p["fail"])
    r["goodput_mbps"] = round(r["bytes"] * 8 / secs / 1e6, 3)
    for d in ("down", "up"):
        x = [y for _, e, y in res if e == d]
        if x and c["dir"] == "both": r[f"goodput_{d}_mbps"] = round(sum(y["bytes"] for y in x) * 8 / max(y["seconds"] for y in x) / 1e6, 3)
    errs = {}
    for *_, x in res:
        for k, v in (x.get("errors") or {}).items(): errs[k] = errs.get(k, 0) + v
    if errs: r["errors"], r["first_fail_s"] = errs, round(min(x["first_fail_s"] for *_, x in res if x["fail"]), 2)
    if c["clients"] > 1:
        per = [x["goodput_mbps"] for i, d, x in res if not (c["heavy"] and i == 0)]
        r["fairness_jain"] = round(jain(per), 3)
        r["client_mbps_min"], r["client_mbps_max"] = round(min(per), 3), round(max(per), 3)
        if c["heavy"]: r["heavy_client_mbps"] = round(res[0][2]["goodput_mbps"], 3)
    if r["checksum_mismatch"]: r["status"] = "corrupt"
    elif r["fail"]: r["status"] = "failed-transfers"


def fault_run(lab, c, r):
    before, watch = 8, 100  # a lost peer may take 60 s to be noticed with the 30 s keepalive timeout
    pr = lab.tool("probe", "-dur", f"{before + c['fault_s'] + watch}s", "-interval", "100ms", "-timeout", "3s")
    ts = transfers(lab, c, 256 << 10, before + c["fault_s"] + watch - 5)
    time.sleep(before)
    t_fault = time.time()
    if c["fault"] == "server-kill": lab.server.stop(); time.sleep(c["fault_s"]); t_restore = time.time(); lab.start_server(**lab.srv_args)
    elif c["fault"] == "client-kill": lab.clients[0].stop(); t_restore = time.time(); lab.respawn_client(0)
    elif c["fault"] == "blackhole": lab.set_loss(100); time.sleep(c["fault_s"]); lab.set_loss(c["loss"]); t_restore = time.time()
    elif c["fault"] == "link-down": lab.set_client_link(False); time.sleep(c["fault_s"]); lab.set_client_link(True); t_restore = time.time()
    p = lab.finish(pr)
    res = [lab.finish(t, 400) for *_, t in ts]
    r.update(recovery(p["probes"], t_fault, t_restore))
    r["ok_before_fault"] = sum(1 for x in p["probes"] if x["ok"] and x["done"] < t_fault)
    r.update(ok=sum(x["ok"] for x in res), fail=sum(x["fail"] for x in res), checksum_mismatch=sum(x["checksum_mismatch"] for x in res), bytes=sum(x["bytes"] for x in res))
    # after the dust settles a clean verified transfer must work
    post = lab.finish(lab.tool("fetch", "-dir", "down", "-size", 1 << 20, "-conns", 2, "-repeat", 1, "-timeout", "60s"))
    r["post_ok"], r["post_fail"] = post["ok"], post["fail"]
    if r["checksum_mismatch"]: r["status"] = "corrupt"
    elif not r["ok_before_fault"]: r["status"] = "invalid: no traffic before the fault"
    elif r["recovery_s"] is None or post["fail"]: r["status"] = "not-recovered"


def select(a):
    cs = [c for c in CELLS if (c["name"] in a.cells.split(",") if a.cells else a.set == "all" or a.set in c["sets"])]
    if a.cells and len(cs) != len(set(a.cells.split(","))): sys.exit("unknown cell name")
    i, n = (int(x) for x in a.shard.split("/"))
    return cs[i - 1::n]


def cmd_run(a):
    os.makedirs(a.out, exist_ok=True)
    env = {"kernel": platform.release(), "cpus": os.cpu_count(), "pinning": labnet.CPUS, "builds": {b: describe(binary(b)) for b in BUILDS},
           "started": int(time.time()), "note": "shared runner: comparative only, not a capacity guarantee"}
    json.dump(env, open(f"{a.out}/environment.json", "w"), indent=1)
    with open(f"{a.out}/results.jsonl", "a") as f:
        for c in select(a):
            for rep in range(a.first_rep, a.first_rep + (a.reps or c["reps"] or 2)):
                vs = c["variants"]; k = rep % len(vs)
                for b in vs[k:] + vs[:k]:  # rotate the order: neither warm-up nor drift may favour one build
                    try: r = run_cell(c, b, rep, a.out)
                    except Exception as e: r = {"cell": c["name"], "build": b, "rep": rep, "status": "harness-error", "error": repr(e)[-600:]}
                    f.write(json.dumps(r) + "\n"); f.flush()
                    log(c["name"], b, rep, r["status"], {k: r.get(k) for k in ("goodput_mbps", "recovery_s", "seconds", "fail", "error") if r.get(k) is not None})


COLS = [("goodput_mbps", "goodput Mbit/s"), ("latency_p50_ms", "latency p50 ms"), ("latency_p95_ms", "p95"), ("latency_p99_ms", "p99"), ("cpu_s_per_gbit", "CPU s/Gbit"),
        ("srv_peak_rss_mb", "RSS srv MB"), ("cli_peak_rss_mb", "RSS cli MB"), ("srv_goroutines", "gor. srv"), ("srv_fds", "fds srv"), ("cli_fds", "fds cli"),
        ("srv_retrans_pct", "retrans srv %"), ("cli_retrans_pct", "cli %"), ("fairness_jain", "Jain")]


def cmd_report(a):
    rows, envs = [], []
    for d in a.dirs:
        rows += [json.loads(l) for l in open(f"{d}/results.jsonl")]
        envs.append(json.load(open(f"{d}/environment.json")))
    by = {}
    for r in rows: by.setdefault(r["cell"], {}).setdefault(r["build"], []).append(r)
    med = lambda rs, k: (lambda v: st.median(v) if v else None)([r[k] for r in rs if r.get(k) is not None])
    show = lambda v: "n/a" if v is None else f"{v:.0f}" if abs(v) >= 100 else f"{v:.3g}"
    out, summary, bad = [], {"environments": envs, "cells": {}, "problems": []}, summary_bad(by)
    summary["problems"] = bad
    b = envs[0]["builds"]
    out += ["## Lab matrix", "", "Shared hosted runner. Numbers compare builds that ran interleaved on the same machine; they are **not** a capacity guarantee.", "",
            *(f"- `{n}` = commit `{b[n]['commit'][:12]}`, sha256 `{b[n]['sha256'][:16]}…`" for n in BUILDS), f"- kernel {envs[0]['kernel']}, {envs[0]['cpus']} vCPU", ""]
    out += ["### Load cells (median over repetitions)", "", "| cell | build | runs ok | " + " | ".join(t for _, t in COLS) + " |", "|---|---|---|" + "---|" * len(COLS)]
    faults = ["### Recovery", "", "Seconds from the moment the path or process was back to the first answered probe (100 ms probes); every repetition listed.", "",
              "| cell | build | recovery s | total outage s | last failing probe s | clean transfer afterwards |", "|---|---|---|---|---|---|"]
    for name in [c["name"] for c in CELLS if c["name"] in by]:
        c = next(c for c in CELLS if c["name"] == name)
        for n in c["variants"]:
            rs = by[name].get(n, [])
            if not rs: continue
            good = sum(r["status"] == "ok" for r in rs)
            summary["cells"].setdefault(name, {})[n] = {"runs": len(rs), "ok": good, "statuses": sorted({r["status"] for r in rs}), "identity": rs[0].get("identity"),
                                                       **{k: med(rs, k) for k in [k for k, _ in COLS] + ["recovery_s", "outage_s", "last_fail_s", "xfer_max_s", "srv_cpu_s", "cli_cpu_s",
                                                          "cli_goroutines", "shaper_drops", "client_mbps_min", "client_mbps_max", "heavy_client_mbps"]}}
            if c["fault"]:
                lst = lambda k: ", ".join("never" if r.get(k) is None else str(r[k]) for r in rs)
                faults.append(f"| {name} | {n} | {lst('recovery_s')} | {lst('outage_s')} | {lst('last_fail_s')} | {sum(not r.get('post_fail', 1) for r in rs)}/{len(rs)} |")
            else:
                cond = f"{name}<br>{c['rtt']} ms, {c['loss']}%, {c['mbps']} Mbit, {c['dir']}, {c['clients']}x{c['streams']} streams" + (f", conn {c['conn']}" if c["conn"] > 1 else "") + (", window-limited" if rs[0].get("window_limited") else "") if n == c["variants"][0] else ""
                out.append(f"| {cond} | {n} | {good}/{len(rs)} | " + " | ".join(show(med(rs, k)) for k, _ in COLS) + " |")
    out += window_table(by) + [""] + faults + ["", "### Problems", ""] + ([f"- {x}" for x in bad] or ["none"])
    print("\n".join(out))
    json.dump(summary, open(f"{a.dirs[0]}/summary.json", "w"), indent=1)
    gate = [x for x in bad if x.startswith("GATE")]
    if gate and a.gate: print("\n".join(gate), file=sys.stderr); sys.exit(1)


def window_table(by):
    names = [c["name"] for c in CELLS if c["name"].startswith("window-") and c["name"] in by]
    if not names: return []
    out = ["", "### Window variants", "", "Goodput covers completed runs only: median (min to max). Probes are pooled over all runs, 30 s timeout each.", "",
           "| cell | variant | runs completed | transfers completed | probes answered | goodput Mbit/s | first failure s, per failed run | sessions replaced |", "|---|---|---|---|---|---|---|---|"]
    for name in names:
        for v in next(c for c in CELLS if c["name"] == name)["variants"]:
            rs = by[name].get(v, [])
            if not rs: continue
            tot = lambda k: sum(r.get(k) or 0 for r in rs)
            good = [r["goodput_mbps"] for r in rs if r["status"] == "ok"]
            po, pn = tot("probe_ok"), tot("probe_ok") + tot("probe_fail")
            rec = [r.get("session_recoveries") for r in rs]
            out.append(f"| {name} | {v} | {len(good)}/{len(rs)} | {tot('ok')}/{tot('ok') + tot('fail')} | {po}/{pn}" + (f" ({100 * po / pn:.0f}%)" if pn else "") + " | "
                       + (f"{st.median(good):.3g} ({min(good):.3g} to {max(good):.3g})" if good else "none completed") + " | "
                       + (", ".join(str(r["first_fail_s"]) for r in rs if r.get("first_fail_s") is not None) or "-") + " | "
                       + ("n/a" if None in rec else f"{sum(rec):.0f}") + " |")
    return out


TUNED = ("new-wnd128", "new-adaptive")  # settings that exist for the slow link: they have to work there, every time
MIN_PROBES, MIN_FAST = 0.95, 0.9


def summary_bad(by):
    """GATE lines fail the workflow: harness trouble, corruption anywhere, the new build failing where the previous one did
    not, and in the window cells: any failure of a slow-link setting, unanswered probes, or a fast path that got slower."""
    bad = []
    for name, builds in by.items():
        window = name.startswith("window-")
        for n, rs in builds.items():
            for r in rs:
                if r["status"] == "ok": continue
                d = f"{name} / {n} / rep {r['rep']}: {r['status']} {r.get('errors') or r.get('error') or ''} first failure after {r.get('first_fail_s', '?')} s".replace("\n", " ")
                if r.get("partial_upload_bytes") is not None: d += f", {r['partial_upload_bytes']} bytes of unfinished uploads arrived"
                hard = r["status"] in ("corrupt", "harness-error") or r["status"].startswith("invalid") or (n == "new" and all(p["status"] == "ok" for p in builds.get("prev", []))) \
                    or (window and n in TUNED)
                bad.append(("GATE " if hard else "") + d)
        g = lambda n: [r["goodput_mbps"] for r in builds.get(n, []) if r.get("goodput_mbps")]
        if g("new") and g("prev") and st.median(g("new")) < 0.7 * st.median(g("prev")):
            bad.append(f"{name}: new reaches {st.median(g('new')):.3g} Mbit/s against {st.median(g('prev')):.3g} for prev (informational on shared runners)")
        if not window: continue
        for n in TUNED:
            ok, fail = (sum(r.get(k) or 0 for r in builds.get(n, [])) for k in ("probe_ok", "probe_fail"))
            if ok + fail and ok / (ok + fail) < MIN_PROBES: bad.append(f"GATE {name} / {n}: only {ok} of {ok + fail} probes answered")
        if "prev" in builds:  # the fast cells; interleaved on one machine, so the medians are comparable
            for n, ref in (("new", "prev"), ("new-adaptive", "new")):
                if g(ref) and (not g(n) or st.median(g(n)) < MIN_FAST * st.median(g(ref))):
                    bad.append(f"GATE {name}: {n} reaches {st.median(g(n) or [0]):.3g} Mbit/s against {st.median(g(ref)):.3g} for {ref}")
    return bad


def main():
    p = argparse.ArgumentParser(); s = p.add_subparsers(dest="cmd", required=True)
    for n in ("run", "list"):
        q = s.add_parser(n); q.add_argument("--set", default="smoke", choices=["smoke", "full", "slow", "window-slow", "window-fast", "all"]); q.add_argument("--shard", default="1/1"); q.add_argument("--cells", default="")
        q.add_argument("--reps", type=int, default=0); q.add_argument("--first-rep", type=int, default=1); q.add_argument("--out", default="/results/matrix")
    q = s.add_parser("report"); q.add_argument("dirs", nargs="+"); q.add_argument("--gate", action="store_true")
    a = p.parse_args()
    if a.cmd == "list": print(*(f"{c['name']}: {volume(c)} bytes/stream" for c in select(a)), sep="\n")
    else: {"run": cmd_run, "report": cmd_report}[a.cmd](a)


if __name__ == "__main__": main()
