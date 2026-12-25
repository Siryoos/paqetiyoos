#!/usr/bin/env python3
"""Client acceptance on Linux, macOS and Windows with the released program, a real server process and no test build.

usage: e2e.py --bin PATH --out DIR [--windows-archive DIR]     (root or an elevated shell)

Packet path:
  linux    raw frames between network namespaces: client - router - server; the client has two uplinks
  macos    raw frames over a pair of fake Ethernet interfaces (feth)
  windows  a stand-in for wpcap.dll (wpcap_stub.c, already in System32\\Npcap): NOT the Npcap driver, NOT the network card

One JSON line per check goes to DIR/results.jsonl. Secrets are random and searched for in everything the programs print.
"""
import argparse, ctypes, datetime, hashlib, http.client, json, os, pathlib, re, secrets, shutil, signal, socket, struct
import subprocess, sys, tempfile, threading, time

ap = argparse.ArgumentParser()
ap.add_argument("--bin", required=True); ap.add_argument("--out", required=True); ap.add_argument("--windows-archive")
A = ap.parse_args()
OS = {"linux": "linux", "darwin": "macos", "win32": "windows"}[sys.platform]
BIN, OUT = str(pathlib.Path(A.bin).resolve()), pathlib.Path(A.out).resolve()
OUT.mkdir(parents=True, exist_ok=True)
W = pathlib.Path(tempfile.mkdtemp(prefix="pq", dir="/tmp" if OS != "windows" else None)).resolve()
CONF = W / "c"            # short: a socket path has a limit
RES = open(OUT / "results.jsonl", "w", encoding="utf-8")
FAILED, PRINTED = [], []  # PRINTED: every output of the programs
KEY, TOKEN, ACCOUNT, NODE = (secrets.token_hex(24), secrets.token_hex(24), "acct-" + secrets.token_hex(4), secrets.token_hex(24))
MB = 1000 * 1000

def res(name, ok, detail=""):
    status = ok if isinstance(ok, str) else "PASS" if ok else "FAIL"
    if status == "FAIL": FAILED.append(name)
    line = json.dumps({"platform": OS, "check": name, "status": status, "detail": str(detail)[:600]})
    print(line, flush=True); RES.write(line + "\n"); RES.flush()
    return status == "PASS"

def sh(*cmd, ns=None, check=True, timeout=90, **kw):
    if ns: cmd = ("ip", "netns", "exec", ns) + cmd
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, timeout=timeout, encoding="utf-8", errors="replace", **kw)
    PRINTED.append(r.stdout + r.stderr)
    if check and r.returncode: raise RuntimeError(f"{cmd[:4]} -> {r.returncode}: {(r.stdout + r.stderr)[-1500:]}")
    return r

def in_ns(ns, f):
    """Runs f in a network namespace: a socket belongs to the namespace in which it was made."""
    if not ns: return f()
    box = {}
    def body():
        try:
            fd = os.open(f"/run/netns/{ns}", os.O_RDONLY); os.setns(fd, 0x40000000); os.close(fd)
            box["v"] = f()
        except BaseException as e: box["e"] = e
    t = threading.Thread(target=body); t.start(); t.join()
    if "e" in box: raise box["e"]
    return box["v"]

def until(f, seconds, every=0.5):
    end = time.time() + seconds
    while True:
        try:
            v = f()
            if v: return v
        except Exception as e: v = e
        if time.time() > end: return None
        time.sleep(every)

# ---------------------------------------------------------------- networks
CLI = SRV = None
def net_linux():
    global CLI, SRV
    CLI, SRV = "cli", "srv"
    for n in ("cli", "rtr", "srv"): sh("ip", "netns", "add", n); sh("ip", "-n", n, "link", "set", "lo", "up")
    for i, (n, ifc) in enumerate([("cli", "c0"), ("cli", "c1"), ("srv", "s0")], 1):
        sh("ip", "link", "add", ifc, "netns", n, "type", "veth", "peer", "name", f"r{i}", "netns", "rtr")
        sh("ip", "-n", n, "addr", "add", f"10.{i}.0.2/24", "dev", ifc); sh("ip", "-n", "rtr", "addr", "add", f"10.{i}.0.1/24", "dev", f"r{i}")
        sh("ip", "-n", n, "link", "set", ifc, "up"); sh("ip", "-n", "rtr", "link", "set", f"r{i}", "up")
        sh("ethtool", "-K", ifc, "tso", "off", "gso", "off", "gro", "off", ns=n, check=False)
    sh("sysctl", "-qw", "net.ipv4.ip_forward=1", ns="rtr")
    sh("ip", "-n", "cli", "route", "add", "default", "via", "10.1.0.1"); sh("ip", "-n", "srv", "route", "add", "default", "via", "10.3.0.1")
    mac = json.loads(sh("ip", "-n", "rtr", "-j", "link", "show", "r3").stdout)[0]["address"]
    return {"server": "10.3.0.2", "iface": "s0", "mac": mac, "guid": "", "manual": []}
def net_macos():
    mac = {}
    for i in (0, 1): sh("ifconfig", f"feth{i}", "create")
    sh("ifconfig", "feth0", "peer", "feth1")
    for i in (0, 1):
        sh("ifconfig", f"feth{i}", f"10.77.0.{i + 1}/24", "up")
        mac[i] = re.search(r"ether (\S+)", sh("ifconfig", f"feth{i}").stdout)[1]
    return {"server": "10.77.0.2", "iface": "feth1", "mac": mac[0], "guid": "",
            "manual": ["--interface", "feth0", "--address", "10.77.0.1", "--gateway-mac", mac[1]]}
def net_windows():  # the stub needs no addresses; the client detects the real adapter, the server borrows it afterwards
    return {"server": "198.51.100.7", "iface": None, "mac": "02:00:00:00:00:01", "guid": None, "manual": []}

# ---------------------------------------------------------------- target: sends or takes N bytes
def target():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(16)
    def serve(c):
        try:
            op, n = struct.unpack("!cQ", recvn(c, 9))
            if op == b"D":
                h, left = hashlib.sha256(), n
                while left:
                    b = os.urandom(min(65536, left)); c.sendall(b); h.update(b); left -= len(b)
                c.sendall(h.digest())
            else: c.sendall(digest(c, n))
        except Exception: pass
        finally: c.close()
    def loop():
        while True: threading.Thread(target=serve, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s.getsockname()[1]
def recvn(c, n):
    b = b""
    while len(b) < n:
        x = c.recv(n - len(b))
        if not x: raise EOFError(f"connection ended after {len(b)} of {n} bytes")
        b += x
    return b
def digest(c, n):
    h = hashlib.sha256()
    while n:
        b = c.recv(min(65536, n))
        if not b: raise EOFError("connection ended early")
        h.update(b); n -= len(b)
    return h.digest()

def transfer(op, n, timeout=60):
    def go():
        c = socket.create_connection(("127.0.0.1", 1080), timeout); c.settimeout(timeout)
        with c:
            c.sendall(b"\5\1\0"); assert recvn(c, 2) == b"\5\0"
            c.sendall(b"\5\1\0\1\x7f\0\0\1" + struct.pack("!H", TARGET)); r = recvn(c, 10)
            if r[1]: raise RuntimeError(f"SOCKS reply {r[1]}")
            c.sendall(struct.pack("!cQ", op, n))
            if op == b"D": return digest(c, n) == recvn(c, 32)
            h, left = hashlib.sha256(), n
            while left:
                b = os.urandom(min(65536, left)); c.sendall(b); h.update(b); left -= len(b)
            return recvn(c, 32) == h.digest()
    return in_ns(CLI, go)
def moves(name, op=b"D", n=2 * MB, tries=1):
    err = t0 = None
    for _ in range(tries):
        t0 = time.time()
        try:
            if transfer(op, n): return res(name, True, f"{n} bytes, checksum equal, {time.time() - t0:.1f} s")
            err = "checksum differs"
        except Exception as e: err = repr(e)
        time.sleep(1)
    return res(name, False, err)

# ---------------------------------------------------------------- server
def server_files(net):
    subj = ["-subj", "/CN=lab"]
    sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2", *subj, "-keyout", W / "n.key", "-out", W / "n.crt",
       env={**os.environ, "MSYS_NO_PATHCONV": "1"})
    pub = subprocess.run(["openssl", "x509", "-in", str(W / "n.crt"), "-pubkey", "-noout"], capture_output=True, check=True).stdout
    der = subprocess.run(["openssl", "pkey", "-pubin", "-outform", "der"], input=pub, capture_output=True, check=True).stdout
    (W / "k").write_text(KEY); (W / "node.token").write_text(NODE)
    return hashlib.sha256(der).hexdigest()
def q(p): return json.dumps(str(p))  # a JSON string is a YAML string
def server_conf(net):
    (W / "s.yaml").write_text(f"""role: server
log: {{level: info}}
listen: {{addr: ":9443"}}
network:
  interface: {q(net['iface'])}
  guid: {q(net['guid'])}
  ipv4: {{addr: "{net['server']}:9443", router_mac: "{net['mac']}"}}
transport:
  protocol: kcp
  kcp: {{mode: fast, block: aes-128-gcm, key_file: {q(W / 'k')}, replay_guard: true}}
  tls: {{enabled: true, cert_file: {q(W / 'n.crt')}, key_file: {q(W / 'n.key')}}}
security: {{strict: true}}
accounts: {{enabled: true, require: true, state_dir: {q(W / 'state')}}}
node_api: {{listen: "127.0.0.1:9444", token_file: {q(W / 'node.token')}}}
exits: [{{tag: direct, label: Direct, country: DE, kind: direct}}]
""")
GROUP = {"creationflags": getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)}
def spawn(ns, log, *args):
    cmd = (["ip", "netns", "exec", ns] if ns else []) + [BIN, *map(str, args)]
    return subprocess.Popen(cmd, stdout=open(log, "ab"), stderr=subprocess.STDOUT, **GROUP)
def api(method, path, body=None):
    def go():
        c = http.client.HTTPConnection("127.0.0.1", 9444, timeout=5)
        c.request(method, path, json.dumps(body) if body else None, {"Authorization": "Bearer " + NODE, "Content-Type": "application/json"})
        r = c.getresponse(); d = r.read()
        if r.status >= 300: raise RuntimeError(f"node API {r.status} {d[:200]}")
        return json.loads(d)
    return in_ns(SRV, go)
def start_server():
    p = spawn(SRV, W / "server.log", "run", "-c", W / "s.yaml")
    if not until(lambda: p.poll() is not None or api("GET", "/v1/info")["ready"], 20) or p.poll() is not None:
        raise RuntimeError("server did not start: " + (W / "server.log").read_text(errors="replace")[-1500:])
    return p
GEN = 0
def account(**kw):
    global GEN
    GEN += 1
    body = {"generation": GEN, "token_sha256": [hashlib.sha256(TOKEN.encode()).hexdigest()], "disabled": False, "expires_at": EXPIRES,
            "quota_total_bytes": 500 * MB, "max_sessions": 1, "max_streams": 64, "bandwidth_kbps": 0, "allowed_exits": []}
    return api("PUT", "/v1/accounts/" + ACCOUNT, {**body, **kw})

# ---------------------------------------------------------------- client
def status():
    r = sh(CLIENT_BIN, "status", "-c", CONF / "client.yaml", "--json", ns=CLI, check=False)
    return json.loads(r.stdout) if r.stdout.strip() else {"state": "not running", "error": r.stderr.strip()}
def state(want, seconds, more=lambda s: True):
    t0, last = time.time(), {}
    def ok():
        nonlocal last
        last = status()
        return last["state"] == want and more(last)
    ok_ = until(ok, seconds)
    return bool(ok_), f"{last.get('state')} after {time.time() - t0:.1f} s", last
def reconnects(s): return sum(x["recoveries"] for x in s["sessions"])
def client_log(): return (LOG.read_text(errors="replace") if LOG.exists() else "")
def suspend(pids, stop):
    for pid in pids:
        if OS != "windows": os.kill(pid, signal.SIGSTOP if stop else signal.SIGCONT); continue
        k = ctypes.windll.kernel32; k.OpenProcess.restype = ctypes.c_void_p
        h = ctypes.c_void_p(k.OpenProcess(0x0800, False, pid))
        assert h.value, "cannot open the process"
        r = getattr(ctypes.windll.ntdll, "NtSuspendProcess" if stop else "NtResumeProcess")(h); k.CloseHandle(h)
        assert r == 0, f"NTSTATUS {r:#x}"
def client_pids():
    if OS == "windows":
        o = sh("powershell", "-NoProfile", "-Command", f"Get-Process paqet -ErrorAction SilentlyContinue | ? Path -eq '{CLIENT_BIN}' | % Id; exit 0").stdout
    else: o = sh("pgrep", "-f", f"run -c {CONF}/client.yaml", check=False).stdout
    return [int(x) for x in o.split()]
def ps(*args): return sh("powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", *args, check=False, timeout=180)

EXPIRES = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
CLIENT_BIN, LOG = BIN, W / "client.log"
procs = []

def main():
    global TARGET, CLIENT_BIN, LOG, CONF
    net = {"linux": net_linux, "macos": net_macos, "windows": net_windows}[OS]()
    TARGET = in_ns(SRV, target)
    pin = server_files(net)
    prof = W / "profile.json"
    prof.write_text(json.dumps({"format": "paqet-profile", "version": 1, "name": "Test", "server": {"addr": net["server"] + ":9443", "tls_spki_sha256": [pin]},
        "transport": {"protocol": "kcp", "conn": 1, "mode": "fast", "mtu": 1350, "block": "aes-128-gcm", "key": KEY},
        "account": {"id": ACCOUNT, "token": TOKEN}, "exit": "direct", "expires_at": EXPIRES}))
    r = sh(BIN, "version"); res("runs", True, r.stdout.replace("\n", "; "))

    # ---- install and import
    if OS == "windows":
        stub, away = pathlib.Path(os.environ["SystemRoot"], r"System32\Npcap\wpcap.dll"), W / "wpcap.dll"
        shutil.move(stub, away)  # first as on a computer without Npcap
        CONF = pathlib.Path(os.environ["LOCALAPPDATA"], "paqet"); LOG = CONF / "client.log"
        CLIENT_BIN = str(pathlib.Path(os.environ["ProgramFiles"], "paqet", "paqet.exe"))
        inst = pathlib.Path(A.windows_archive, "install.ps1").resolve()
        r = ps(inst, "-Action", "Install", "-ProfilePath", prof)
        res("install", r.returncode == 0 and pathlib.Path(CLIENT_BIN).exists() and (CONF / "client.yaml").exists(), r.stdout + r.stderr)
        res("missing_npcap_is_explained_by_installer", "npcap.com" in r.stdout + r.stderr and not client_pids())
        r = sh(CLIENT_BIN, "run", "-c", CONF / "client.yaml", check=False, timeout=30)
        res("missing_npcap_is_explained_by_client", r.returncode != 0 and "Npcap is not installed" in r.stdout + r.stderr, r.stdout + r.stderr)
        shutil.move(away, stub)
        acl = sh("icacls", CONF / "account.token").stdout
        res("secret_files_closed_to_other_users", not re.search(r"Everyone|BUILTIN\\Users|Authenticated Users", acl), re.sub(r"\S*\\account.token", "", acl))
    else:
        extra = ["--secret-store", "keychain"] if OS == "macos" else []
        r = sh(BIN, "import", prof, "--dir", CONF, *net["manual"], *extra, ns=CLI)
        res("import", "wrote" in r.stdout, "network " + ("given by hand" if net["manual"] else "detected") + f"; store {extra[-1:] or ['file']}")
        res("secret_files_closed_to_other_users", all(f.stat().st_mode & 0o77 == 0 for f in [CONF, *CONF.iterdir()]))
    if OS == "macos":  # the uplink of the machine itself
        r = sh(BIN, "import", prof, "--dir", W / "d", check=False)
        res("network_detection", r.returncode == 0, "real uplink of the machine" if r.returncode == 0 else r.stderr)
        sh(BIN, "forget", "--dir", W / "d", check=False)
    text = {}
    for f in CONF.iterdir():
        try:
            if f.is_file(): text[f.name] = f.read_text(errors="replace")
        except OSError:  # a socket or another special file
            pass
    want = {"windows": "dpapi", "macos": "keychain", "linux": "file"}[OS]
    sealed = all(text[f].startswith(f"paqet-secret:v1:{want}:") for f in ("kcp.key", "account.token")) if want != "file" else True
    leaked = [n for n, t in text.items() if (KEY in t or TOKEN in t) and (want != "file" or n == "client.yaml")]
    res("secret_store_" + want, sealed and not leaked, f"files with a plain secret where none belongs: {leaked}")
    if net["iface"] is None:
        y = text["client.yaml"]
        net["iface"] = re.search(r"^  interface: (.+)$", y, re.M)[1].strip("\"'"); net["guid"] = json.loads('"' + re.search(r"^  guid: (.+)$", y, re.M)[1].strip("\"'").replace("\\\\", "\\").replace("\\", "\\\\") + '"')
        res("network_detection", "auto_detect: true" in y and net["guid"].startswith("\\Device\\NPF_{"), "real adapter of the machine")

    # ---- connect
    server_conf(net); server = start_server(); procs.append(server)
    account()
    if OS == "windows":
        r = ps(inst, "-Action", "Install")  # again, now with the library: also covers an upgrade in place
        up = until(client_pids, 15)
        res("scheduled_task_runs_client", bool(up), r.stdout + r.stderr)
        if not up: procs.append(subprocess.Popen([CLIENT_BIN, "run", "-c", str(CONF / "client.yaml"), "--log-file", str(LOG)], **GROUP))
    else: procs.append(spawn(CLI, LOG, "run", "-c", CONF / "client.yaml"))
    ok, d, s = state("connected", 40)
    if not res("connect", ok, d): raise RuntimeError("no connection: " + json.dumps(s))
    moves("download", b"D", 5 * MB); moves("upload", b"U", 2 * MB)

    # ---- usage, quota, expiry
    ok, d, s = state("connected", 40, lambda s: s["account"]["source"] == "server" and s["account"]["down"] >= 5 * MB)
    a = s.get("account") or {}
    node = next(x for x in api("GET", "/v1/usage")["accounts"] if x["id"] == ACCOUNT)
    res("usage_shown", ok and a["up"] >= 2 * MB and a["down"] == node["down"] and a["up"] == node["up"], f"client {a.get('up')}/{a.get('down')}, server {node['up']}/{node['down']}")
    res("remaining_quota_shown", a.get("remaining_bytes") == 500 * MB - a.get("up", 0) - a.get("down", 0), a.get("remaining_bytes"))
    res("expiry_shown", a.get("expires_at") == EXPIRES, a.get("expires_at"))
    r = sh(CLIENT_BIN, "status", "-c", CONF / "client.yaml", ns=CLI); res("status_text", "remaining:" in r.stdout and "expires:" in r.stdout, r.stdout)
    r = sh(CLIENT_BIN, "diag", "-c", CONF / "client.yaml", ns=CLI); dg = json.loads(r.stdout)
    (OUT / "diag.json").write_text(r.stdout)
    bad = [c for c in dg["checks"] if not c["ok"]]
    leak = [n for n, v in {"key": KEY, "token": TOKEN, "account": ACCOUNT, "server": net["server"], "pin": pin}.items() if v in r.stdout]
    res("diagnostics_without_secrets", not leak and dg["status"]["state"] == "connected", f"leaked: {leak}; failed checks: {bad}")

    # ---- the server crashes and comes back
    n = reconnects(status())
    server.kill(); server.wait()
    ok, d, _ = state("connecting", 40); res("server_loss_noticed", ok, d)
    server = start_server(); procs.append(server); t0 = time.time()
    ok, d, s = state("connected", 60, lambda s: reconnects(s) > n)
    res("reconnect_after_server_restart", ok, d); moves("transfer_after_server_restart")
    # ---- refusals, and recovery without a restart. The client asks again at most every 2 minutes.
    account(quota_total_bytes=1)
    ok, d, s = state("refused", 60, lambda s: s.get("account_refused") == "quota")
    res("quota_exhausted_shown", ok and s["account"]["source"] == "last_known", d + f", {s.get('account_refused')}, {s.get('account')}")
    account(expires_at="2020-01-01T00:00:00Z")
    ok, d, s = state("refused", 150, lambda s: s.get("account_refused") == "expired"); res("expired_shown", ok, d)
    account(quota_total_bytes=900 * MB)
    ok, d, s = state("connected", 180); res("recovers_when_account_is_restored", ok, d); moves("transfer_after_restore")

    # ---- sleep, imitated
    n, pids = reconnects(status()), client_pids()
    suspend(pids, True); time.sleep(30); suspend(pids, False)
    ok, d, s = state("connected", 40, lambda s: reconnects(s) > n)
    res("recovers_after_suspension", ok and "asleep" in client_log(), d + "; the process was suspended for 30 s, the machine did not sleep"); moves("transfer_after_suspension")
    # ---- another network
    if OS == "linux":
        n = reconnects(status())
        sh("ip", "-n", "cli", "link", "set", "c0", "down"); sh("ip", "-n", "cli", "route", "replace", "default", "via", "10.2.0.1")
        ok, d, s = state("connected", 40, lambda s: reconnects(s) > n)
        # The session can come back before the uplink watcher's next tick logs the change.
        noticed = until(lambda: "network has changed" in client_log(), 20)
        res("follows_network_change", ok and bool(noticed), d + "; other interface, address and gateway"); moves("transfer_after_network_change")
        sh("ip", "-n", "cli", "link", "set", "c1", "down")
        ok, d, _ = state("offline", 40); res("offline_shown", ok, d)
        sh("ip", "-n", "cli", "link", "set", "c1", "up"); sh("ip", "-n", "cli", "route", "replace", "default", "via", "10.2.0.1")
        ok, d, _ = state("connected", 40); res("recovers_from_offline", ok, d); moves("transfer_after_offline")
    else: res("follows_network_change", "NOT TESTED", "changing the only uplink of the hosted machine would cut it off; unit tests only")

    # ---- stop and remove
    before = api("GET", "/v1/accounts/" + ACCOUNT)["active_sessions"]
    if OS == "windows":
        r = ps(inst, "-Action", "Uninstall", "-Purge")
        res("uninstall", r.returncode == 0, r.stdout + r.stderr)
        task = sh("schtasks", "/query", "/tn", "paqet client", check=False).returncode
        left = [str(p) for p in (pathlib.Path(CLIENT_BIN).parent, CONF) if p.exists()]
        res("nothing_left", not client_pids() and not left and task != 0, f"left: {left}, task query exit {task}")
    else:
        sh(BIN, "stop", "-c", CONF / "client.yaml", ns=CLI)
        res("stop", until(lambda: procs[1].poll() is not None and not client_pids(), 10))
        sh(BIN, "forget", "--dir", CONF)
        left = CONF.exists()
        if OS == "macos": left = left or sh("security", "find-generic-password", "-s", "paqet", "/Library/Keychains/System.keychain", check=False).returncode == 0
        res("nothing_left", not left)
    # A stale session from the network change above may still be draining at the
    # server, so the clean sign-off must lower the count, not necessarily reach 0.
    ok = until(lambda: api("GET", "/v1/accounts/" + ACCOUNT)["active_sessions"] < before, 3, 0.2)
    after = api("GET", "/v1/accounts/" + ACCOUNT)["active_sessions"]
    res("signed_off_at_server", before >= 1 and bool(ok), f"sessions {before} -> {after} within 3 s; an unannounced loss takes 12 s")

try: main()
except Exception as e:
    import traceback; traceback.print_exc(); res("completed", False, repr(e))
else: res("completed", True)
finally:
    for f in {LOG, W / "client.log", W / "server.log"}:
        if f.exists():
            t = f.read_text(errors="replace"); PRINTED.append(t); (OUT / f"{f.parent.name if f.name != 'server.log' else ''}{f.name}".replace("\\", "")).write_text(t.replace(ACCOUNT, "ACCOUNT"), encoding="utf-8")
    for p in procs:
        if p.poll() is None: p.kill()
    everything = "\n".join(PRINTED)
    res("no_secret_in_any_output", not any(x in everything for x in (KEY, TOKEN, NODE)), f"{len(everything)} characters searched")
    shutil.rmtree(W, ignore_errors=True)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        rows = [json.loads(l) for l in open(OUT / "results.jsonl", encoding="utf-8")]
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            print(f"### Client on {OS}\n\n| check | result | detail |\n|---|---|---|", file=f)
            for r in rows: print(f"| {r['check']} | {r['status']} | {r['detail'][:200].replace('|', '/').replace(chr(10), ' ')} |", file=f)
sys.exit(1 if FAILED else 0)
