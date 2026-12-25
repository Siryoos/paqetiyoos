"""Paqet (raw TCP) against other VPN transports over the same emulated path: same namespaces, netem, payload,
sink and measurement tool for every protocol. Lab numbers only: they say nothing about a mobile carrier or about
censorship resistance. Linux, root; prepare with setup-runner.sh, plus wireguard-tools and Xray in /opt/bin.

  compare.py run --profile clean --rep 1 --out DIR     compare.py report DIR [DIR ...]
"""
import argparse, glob, json, os, random, re, socket, socketserver, ssl, statistics as st, sys, time

import labnet
from labnet import CLI_IP, CPUS, LABTOOL, SRV_IP, Lab, Link, Proc, binary, recovery, sh

TARGET_IP = "11.0.0.1"  # not in a private range, so no proxy applies a private-destination rule to it
TARGET = f"{TARGET_IP}:7000"
labnet.SINK = "0.0.0.0:7000"
XRAY = os.path.join(labnet.BIN_DIR, "xray")
PORT, W = 443, labnet.W

PROFILES = {  # rtt ms, loss %, Mbit/s, jitter ms, TCP congestion control of both namespaces
    "clean": (40, 0.0, 100, 0, "cubic"),
    "mobile": (80, 1.0, 30, 10, "cubic"),
    "degraded": (200, 5.0, 10, 20, "cubic"),
    "mobile-bbr": (80, 1.0, 30, 10, "bbr"),
    "degraded-bbr": (200, 5.0, 10, 20, "bbr"),
}
PROTOCOLS = ["direct", "paqet-raw", "vless-reality", "vless-ws-tls", "vless-grpc-tls", "vmess-tcp", "trojan-tls",
             "shadowsocks", "wireguard"]


def write(name, data):
    path = f"{W}/{name}"
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: f.write(data)
    return path


def xray_proc(ns, cpus, name, cfg, logs):
    path = write(f"{name}.json", json.dumps({"log": {"loglevel": "warning"}, **cfg}))
    return Proc(ns, cpus, [XRAY, "run", "-c", path], f"{logs}/{name}.log")


def socks_in():
    return [{"listen": "127.0.0.1", "port": 1080, "protocol": "socks", "settings": {"udp": True}}]


def tls_files():
    crt, key = f"{W}/tls.crt", f"{W}/tls.key"
    sh(f"openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 -subj /CN=lab.test "
       f"-addext subjectAltName=DNS:lab.test -keyout {key} -out {crt}")
    return crt, key


def xray_pair(proto, logs):
    """(server config, client outbound) for one protocol, with fresh credentials."""
    uid = sh([XRAY, "uuid"]).strip()
    secret = os.urandom(16).hex()
    crt, key = tls_files()

    def tls(net, extra=None, alpn=None):
        srv = {"network": net, "security": "tls", "tlsSettings": {"certificates": [{"certificateFile": crt, "keyFile": key}]}, **(extra or {})}
        # the lab certificate is its own authority; "verify" adds it to the client's roots
        cli = {"network": net, "security": "tls", "tlsSettings": {"serverName": "lab.test", "certificates": [{"certificateFile": crt, "usage": "verify"}]}, **(extra or {})}
        if alpn: srv["tlsSettings"]["alpn"] = cli["tlsSettings"]["alpn"] = alpn
        return srv, cli

    flat = lambda user: {"address": SRV_IP, "port": PORT, **user}  # current Xray rejects the vnext/servers form
    if proto == "vless-reality":
        keys = [l.split(":", 1)[1].strip() for l in sh([XRAY, "x25519"]).splitlines() if ":" in l]
        inbound = {"protocol": "vless", "settings": {"clients": [{"id": uid, "flow": "xtls-rprx-vision"}], "decryption": "none"}}
        ss = {"network": "raw", "security": "reality",
              "realitySettings": {"dest": "127.0.0.1:8443", "serverNames": ["lab.test"], "privateKey": keys[0], "shortIds": ["a1b2"]}}
        cs = {"network": "raw", "security": "reality",
              "realitySettings": {"serverName": "lab.test", "publicKey": keys[1], "shortId": "a1b2", "fingerprint": "chrome"}}
        out = {"protocol": "vless", "settings": flat({"id": uid, "encryption": "none", "flow": "xtls-rprx-vision"}), "streamSettings": cs}
    elif proto in ("vless-ws-tls", "vless-grpc-tls"):
        if proto == "vless-ws-tls": ss, cs = tls("ws", {"wsSettings": {"path": "/w"}}, ["http/1.1"])
        else: ss, cs = tls("grpc", {"grpcSettings": {"serviceName": "g"}}, ["h2"])
        inbound = {"protocol": "vless", "settings": {"clients": [{"id": uid}], "decryption": "none"}}
        out = {"protocol": "vless", "settings": flat({"id": uid, "encryption": "none"}), "streamSettings": cs}
    elif proto == "vmess-tcp":
        ss = {"network": "raw"}
        inbound = {"protocol": "vmess", "settings": {"clients": [{"id": uid}]}}
        out = {"protocol": "vmess", "settings": flat({"id": uid, "security": "auto"}), "streamSettings": ss}
    elif proto == "trojan-tls":
        ss, cs = tls("raw")
        inbound = {"protocol": "trojan", "settings": {"clients": [{"password": secret}]}}
        out = {"protocol": "trojan", "settings": flat({"password": secret}), "streamSettings": cs}
    elif proto == "shadowsocks":
        ss = {"network": "raw"}
        inbound = {"protocol": "shadowsocks", "settings": {"method": "chacha20-ietf-poly1305", "password": secret, "network": "tcp,udp"}}
        out = {"protocol": "shadowsocks", "settings": flat({"method": "chacha20-ietf-poly1305", "password": secret})}
    else: raise ValueError(proto)
    server = {"inbounds": [{"listen": SRV_IP, "port": PORT, "streamSettings": ss, **inbound}], "outbounds": [{"protocol": "freedom"}]}
    return server, out


def cmd_dest(a):
    """The TLS 1.3 site REALITY borrows its handshake from. It must serve connections concurrently: a one-at-a-time
    server queues handshakes on a slow path and the queue then looks like a protocol failure."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(a.cert, a.key)
    ctx.set_alpn_protocols(["h2", "http/1.1"])

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                self.request.settimeout(30)
                with ctx.wrap_socket(self.request, server_side=True) as c:
                    while c.recv(4096): pass
            except OSError: pass

    class Server(socketserver.ThreadingTCPServer):
        daemon_threads, allow_reuse_address, request_queue_size, address_family = True, True, 512, socket.AF_INET

    Server(("127.0.0.1", 8443), Handler).serve_forever()


def wireguard_up():
    keys = {}
    for side in ("srv", "cli"):
        priv = sh("wg genkey").strip()
        keys[side] = (write(f"wg-{side}.key", priv + "\n"), sh(f"wg pubkey < {W}/wg-{side}.key").strip())
    for ns, ip in (("srv", "10.99.0.2"), ("cli", "10.99.0.1")):
        sh(f"ip -n {ns} link add wg0 type wireguard")
        sh(f"ip -n {ns} addr add {ip}/32 dev wg0")
    sh(f"ip netns exec srv wg set wg0 listen-port 51820 private-key {keys['srv'][0]} peer {keys['cli'][1]} allowed-ips 10.99.0.1/32")
    sh(f"ip netns exec cli wg set wg0 private-key {keys['cli'][0]} peer {keys['srv'][1]} allowed-ips {TARGET_IP}/32 endpoint {SRV_IP}:51820")
    for ns in ("srv", "cli"): sh(f"ip -n {ns} link set wg0 mtu 1420 up")
    sh("ip -n srv route add 10.99.0.1/32 dev wg0")
    sh(f"ip -n cli route add {TARGET_IP}/32 dev wg0 src 10.99.0.1")


def start(lab, proto, logs):
    """Starts the server side, then the client; returns the moment the client was started."""
    sh(f"ip -n srv addr add {TARGET_IP}/32 dev lo")
    direct = {"inbounds": socks_in(), "outbounds": [{"protocol": "freedom"}]}
    if proto == "paqet-raw":
        lab.start_server(binary("new"))
        t0 = time.time()
        lab.clients = [lab._client(0, binary("new"), 1, False, None, "warn")]
        return t0
    if proto in ("direct", "wireguard"):
        if proto == "direct": sh(f"ip -n cli route add {TARGET_IP}/32 via {SRV_IP}")
        else: wireguard_up()
        t0 = time.time()
        lab.clients = [xray_proc("cli", CPUS["CLI"], "cli", direct, logs)]
        return t0
    server, out = xray_pair(proto, logs)
    if proto == "vless-reality":  # REALITY borrows the handshake of a real TLS 1.3 site; this one is local
        lab.tools.append(Proc("srv", CPUS["TOOL"], [sys.executable, os.path.abspath(__file__), "dest", f"{W}/tls.crt",
                                                    f"{W}/tls.key"], f"{logs}/dest.log"))
    lab.server = xray_proc("srv", CPUS["SRV"], "srv", server, logs)
    time.sleep(1)
    if not lab.server.alive(): raise RuntimeError("server exited: " + lab.server.tail())
    t0 = time.time()
    lab.clients = [xray_proc("cli", CPUS["CLI"], "cli", {"inbounds": socks_in(), "outbounds": [out]}, logs)]
    return t0


def tool(lab, *args):
    return lab.tool(args[0], "-target", TARGET, *args[1:])


def wire_bytes():
    s = json.loads(sh("ip -j -s -n cli link show c0"))[0]["stats64"]
    return s["rx"]["bytes"] + s["tx"]["bytes"]


def transfer(lab, proto, direction, size, secs):
    procs = [p for p in (lab.server, lab.clients[0]) if p]
    ticks, wire = [p.ticks() for p in procs], wire_bytes()
    loaded = tool(lab, "probe", "-dur", f"{secs}s", "-interval", "250ms", "-timeout", "15s")
    x = lab.finish(tool(lab, "fetch", "-dir", direction, "-size", size, "-conns", 1, "-repeat", 0, "-dur", f"{secs}s", "-timeout", "60s"), 200)
    wire = wire_bytes() - wire
    p = lab.finish(loaded)
    cpu = [(q.ticks() - a) / labnet.HZ for q, a in zip(procs, ticks)]
    out = {f"{direction}_mbps": round(x["bytes"] * 8 / x["seconds"] / 1e6, 3), f"{direction}_ok": x["ok"], f"{direction}_fail": x["fail"],
           f"{direction}_loaded_rtt_p50_ms": round(p["p50_ms"], 1) if p["ok"] else None}
    if x["bytes"]:
        out[f"{direction}_overhead_pct"] = round(100 * (wire / x["bytes"] - 1), 1)
        # kernel paths do their work outside any process, so process time would be misleading there
        if proto not in ("direct", "wireguard"):
            gbit = x["bytes"] * 8 / 1e9
            out[f"{direction}_srv_cpu_s_per_gbit"], out[f"{direction}_cli_cpu_s_per_gbit"] = round(cpu[0] / gbit, 2), round(cpu[1] / gbit, 2)
    return out


def measure(proto, profile, rep, out):
    rtt, loss, mbps, jitter, cc = PROFILES[profile]
    logs = f"{out}/logs/{profile}.{proto}.{rep}"
    r = {"protocol": proto, "profile": profile, "rep": rep, "status": "ok"}
    size = max(256 << 10, int(mbps * 1e6 / 8 / 2))
    with Lab(Link(rtt, loss, mbps, jitter), logs) as lab:
        try:
            for ns in ("cli", "srv"): sh(f"ip netns exec {ns} sysctl -qw net.ipv4.tcp_congestion_control={cc}")
            t0 = start(lab, proto, logs)
            p = lab.finish(tool(lab, "probe", "-dur", "15s", "-interval", "120ms", "-timeout", "5s"))
            good = [x for x in p["probes"] if x["ok"]]
            if not good: raise RuntimeError("no probe ever answered: " + lab.clients[0].tail(800) + (lab.server.tail(800) if lab.server else ""))
            r["connect_s"] = round(min(x["done"] for x in good) - t0, 3)
            settled = [x for x in good if x["t"] > t0 + 3]
            r["rtt_ms"] = [round((x["done"] - x["t"]) * 1000, 2) for x in settled]
            late = [x for x in p["probes"] if x["t"] > t0 + 3]
            r["idle_probe_fail_pct"] = round(100 * sum(1 for x in late if not x["ok"]) / max(1, len(late)), 1)
            for d in ("down", "up"): r.update(transfer(lab, proto, d, size, 20))
            if profile == "clean":
                x = lab.finish(tool(lab, "fetch", "-dir", "down", "-size", 100_000, "-conns", 100, "-repeat", 1, "-timeout", "60s"), 120)
                r["concurrent100_ok"], r["concurrent100_fail"], r["concurrent100_s"] = x["ok"], x["fail"], round(x["seconds"], 2)
            pr = tool(lab, "probe", "-dur", "45s", "-interval", "200ms", "-timeout", "3s")
            time.sleep(5)
            lab.set_loss(100); t_fault = time.time(); time.sleep(10)
            lab.set_loss(None); t_restore = time.time()
            r.update(recovery(lab.finish(pr, 90)["probes"], t_fault, t_restore))
            r["fault_run"] = True
            for role, proc in (("srv", lab.server), ("cli", lab.clients[0])):
                if proc and proto not in ("direct", "wireguard"): r[f"{role}_peak_rss_mb"] = round((proc.status_kb("VmHWM") or 0) / 1024, 1)
            if not lab.clients[0].alive() or (lab.server and not lab.server.alive()): r["status"] = "process-died"
        except Exception as e:  # recorded with its log so a harness fault can be told apart from a protocol fault
            r.update(status="error", error=f"{type(e).__name__}: {e}"[-1500:])
    return r


def cmd_run(a):
    os.makedirs(a.out, exist_ok=True)
    order = [p for p in PROTOCOLS if not a.only or p in a.only.split(",")]
    random.Random(f"{a.profile}/{a.rep}").shuffle(order)
    meta = {"paqet": labnet.describe(binary("new")), "xray": sh([XRAY, "version"]).splitlines()[0], "kernel": os.uname().release,
            "cpus": os.cpu_count(), "order": order, "profile": PROFILES[a.profile]}
    rows = []
    for proto in order:
        labnet.log(a.profile, a.rep, proto)
        rows.append(measure(proto, a.profile, a.rep, a.out))
        labnet.log(json.dumps({k: v for k, v in rows[-1].items() if k != "rtt_ms"}))
        with open(f"{a.out}/{a.profile}-{a.rep}.json", "w") as f: json.dump({"meta": meta, "rows": rows}, f, indent=1)


COLS = [("down_mbps", "down Mbit/s"), ("up_mbps", "up Mbit/s"), ("connect_s", "connect s"), ("recovery_s", "recover s"), ("idle_probe_fail_pct", "failed idle echoes %"),
        ("down_loaded_rtt_p50_ms", "new-conn echo under load ms"), ("down_overhead_pct", "overhead %"), ("down_srv_cpu_s_per_gbit", "server CPU s/Gbit"),
        ("down_cli_cpu_s_per_gbit", "client CPU s/Gbit"), ("srv_peak_rss_mb", "server RSS MB"), ("cli_peak_rss_mb", "client RSS MB"),
        ("concurrent100_fail", "failed of 100 parallel")]


def cmd_report(a):
    rows = [r for d in a.dirs for f in glob.glob(f"{d}/**/*.json", recursive=True) if re.search(rf"({'|'.join(PROFILES)})-\d+\.json$", f)
            for r in json.load(open(f))["rows"]]
    print("# Transport comparison (emulated path, not a mobile network)\n")
    print("Medians over repetitions. An echo is a new connection through the tunnel plus one byte (more than one RTT); percentiles pool every idle probe. `n/a` = not measurable or not run. "
          "`direct` is the no-tunnel baseline through the same local SOCKS hop; `wireguard` is the kernel module behind that hop.\n")
    for profile, (rtt, loss, mbps, jitter, cc) in PROFILES.items():
        sel = [r for r in rows if r["profile"] == profile]
        if not sel: continue
        print(f"## {profile}: RTT {rtt} ms, loss {loss}% each way, {mbps} Mbit/s, jitter {jitter} ms, TCP {cc}\n")
        print("| protocol | runs ok | " + " | ".join(h for _, h in COLS) + " | idle new-conn echo p50/p95/p99 ms |")
        print("|" + "---|" * (len(COLS) + 3))
        for proto in PROTOCOLS:
            rs = [r for r in sel if r["protocol"] == proto]
            if not rs: continue
            ok = [r for r in rs if r["status"] == "ok"]
            cells = []
            for k, _ in COLS:
                v = [r[k] for r in ok if r.get(k) is not None]
                cell = f"{st.median(v):g}" if v else "n/a"
                if k == "recovery_s":  # a path that never came back must not vanish from the median
                    lost = sum(1 for r in ok if r.get("fault_run") and r.get(k) is None)
                    if lost: cell += f" (not recovered {lost}/{len(ok)})"
                cells.append(cell)
            lat = sorted(x for r in ok for x in r["rtt_ms"])
            pct = "/".join(f"{lat[min(len(lat) - 1, int(q * len(lat)))]:.0f}" for q in (.5, .95, .99)) if len(lat) >= 100 else "n/a"
            print(f"| {proto} | {len(ok)}/{len(rs)} | " + " | ".join(cells) + f" | {pct} |")
        print()
    bad = [r for r in rows if r["status"] != "ok"]
    if bad:
        print("## Runs that did not complete (cause not yet established)\n")
        for r in bad: print(f"- {r['profile']} {r['protocol']} rep {r['rep']}: {r['status']}: {r.get('error', '')[:600]!r}")
    return 1 if not rows else 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("run")
    p.add_argument("--profile", required=True, choices=PROFILES)
    p.add_argument("--rep", type=int, default=1)
    p.add_argument("--only", default="")
    p.add_argument("--out", required=True)
    p = sub.add_parser("report")
    p.add_argument("dirs", nargs="+")
    p = sub.add_parser("dest")
    p.add_argument("cert")
    p.add_argument("key")
    a = ap.parse_args()
    sys.exit({"run": cmd_run, "report": cmd_report, "dest": cmd_dest}[a.cmd](a))
