#!/usr/bin/env python3
"""soak-report.py <state dir>: summarises a soak. The verdict is only ever PASS/FAIL after the full configured duration has
elapsed AND that duration is >= 72 h; before that it says RUNNING / INTERRUPTED / SMOKE TEST, never PASS."""
import sys, os, json, csv, time, collections, statistics as st
d = sys.argv[1]
def rd(n, default=None):
    p = os.path.join(d, n); return open(p).read().strip() if os.path.exists(p) else default
start = int(rd("start.epoch", "0")); hours = float(rd("hours", "0")); now = int(time.time())
events = [json.loads(l) for l in open(os.path.join(d, "events.jsonl"))] if os.path.exists(os.path.join(d, "events.jsonl")) else []
loads = []
if os.path.exists(os.path.join(d, "load.jsonl")):
    for l in open(os.path.join(d, "load.jsonl")):
        try: loads.append(json.loads(l))
        except Exception: pass
rows = list(csv.DictReader(open(os.path.join(d, "samples.csv")))) if os.path.exists(os.path.join(d, "samples.csv")) else []
finished = os.path.exists(os.path.join(d, "FINISHED")); stopped = os.path.exists(os.path.join(d, "STOPPED"))
last_sample = int(rows[-1]["epoch"]) if rows else 0
elapsed_h = ((last_sample or now) - start) / 3600 if start else 0
dead = [e for e in events if e["event"] in ("PROCESS_DEAD", "ABORT_PROCESS_DEAD", "SETUP_FAILED")]
print(f"soak state: {d}\nbinary: {rd('binary.txt','?')}\nconfigured {hours} h; elapsed {((now-start)/3600 if start else 0):.2f} h; samples {len(rows)}; last sample {now-last_sample if last_sample else '?'} s ago")
# loads
inj_cycles = {}; cyc_inject = {}
for e in events:
    if e["event"] == "CYCLE": cur = int(e["detail"])
    if e["event"] == "INJECT": cyc_inject[cur] = e["detail"]
tot = collections.Counter(); bad_clean = []; post_bad = []
for r in loads:
    lab = r["label"]; c = int(lab.split("-")[0][1:]); inj = c in cyc_inject
    ok, fail = r.get("ok", 0), r.get("fail", 0)
    tot["ok"] += ok; tot["fail"] += max(fail, 0)
    if "post-inject" in lab:
        if fail != 0: post_bad.append(lab)
    elif fail != 0 and not inj: bad_clean.append((lab, fail))
    if inj and "post-inject" not in lab and fail != 0: tot["fail_in_injected_cycles"] += fail
print(f"transfers ok={tot['ok']} failed={tot['fail']} (failed in cycles with an injected fault: {tot['fail_in_injected_cycles']})")
print(f"cycles={len([e for e in events if e['event']=='CYCLE_END'])} injections={dict(collections.Counter(cyc_inject.values()))}")
print(f"failures in cycles with NO injection: {bad_clean or 'none'}")
print(f"post-injection health transfers failing: {post_bad or 'none'}")
# resource trends
def series(col, scale=1.0): return [(int(r["epoch"]), float(r[col]) * scale) for r in rows if r.get(col) not in (None, "")]
def slope_per_h(xs):  # least squares, after dropping the first hour of warm-up
    xs = [(t, v) for t, v in xs if t - start > 3600]
    if len(xs) < 20: return None
    t0 = xs[0][0]; X = [(t - t0) / 3600 for t, _ in xs]; Y = [v for _, v in xs]
    mx, my = st.mean(X), st.mean(Y); den = sum((x - mx) ** 2 for x in X)
    return sum((x - mx) * (y - my) for x, y in zip(X, Y)) / den if den else 0.0
res = {}
for name, col, sc in (("server RSS MB", "srv_rss_kb", 1/1024), ("client RSS MB", "cli_rss_kb", 1/1024), ("server goroutines", "srv_goroutines", 1), ("client goroutines", "cli_goroutines", 1),
                      ("server fds", "srv_fds", 1), ("client fds", "cli_fds", 1), ("cgroup mem MB", "cgroup_mem_bytes", 1/1048576)):
    s = series(col, sc)
    if s:
        sl = slope_per_h(s); res[name] = (max(v for _, v in s), sl)
        print(f"{name:20s} max {max(v for _,v in s):9.1f}  last {s[-1][1]:9.1f}  trend/h {('%.3f' % sl) if sl is not None else 'n/a (<1 h of data)'}")
if rows:
    print(f"tx-queue drops (server/client, last): {rows[-1]['srv_txdrop']} / {rows[-1]['cli_txdrop']};  session recoveries server/client: {rows[-1]['srv_recov']} / {rows[-1]['cli_recov']};  cgroup CPU-throttle periods: {rows[-1]['cgroup_throttled']}")
print("process deaths / setup failures:", dead or "none")
# verdict
crit = []
if dead: crit.append("process died / setup failed")
if bad_clean: crit.append("transfer failures in cycles with no injected fault")
if post_bad: crit.append("post-injection health transfer failed")
for n, lim in (("server RSS MB", 1.0), ("client RSS MB", 1.0), ("server goroutines", 0.5), ("client goroutines", 0.5), ("server fds", 0.5), ("client fds", 0.5)):
    if n in res and res[n][1] is not None and res[n][1] > lim: crit.append(f"{n} trend {res[n][1]:.2f}/h exceeds {lim}/h")
if "server RSS MB" in res and res["server RSS MB"][0] > 512: crit.append("server RSS above 512 MB")
if hours < 72:
    verdict = f"SMOKE TEST ONLY ({hours} h configured) - NOT a 72 h soak; criteria met so far: {not crit}" if (finished or stopped) else f"SMOKE TEST RUNNING ({hours} h configured) - NOT a 72 h soak"
elif stopped and not finished: verdict = f"INTERRUPTED/STOPPED at {elapsed_h:.1f} h of {hours} h - NOT PASSED"
elif not finished:
    verdict = f"RUNNING: {elapsed_h:.1f} h of {hours} h elapsed - NOT PASSED YET" + (f" (already failing: {crit})" if crit else "")
else:
    verdict = ("FAIL: " + "; ".join(crit)) if crit else f"PASS (all pre-declared criteria met over the full {hours} h)"
print("\nVERDICT:", verdict)
