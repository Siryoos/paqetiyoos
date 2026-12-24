"""Building blocks for the network lab: two namespaces joined by a veth pair with tc netem, real paqet processes on
the raw packet path, and measurements taken from outside the product (/proc, labtool). Linux, root, Python >= 3.12.

Used by matrix.py, interop.py and soak72.py. Prepare the machine with setup-runner.sh first."""
import hashlib, json, math, os, re, secrets, signal, subprocess, sys, threading, time, urllib.request

BIN_DIR = os.environ.get("BIN_DIR", "/opt/bin")
LABTOOL = os.path.join(BIN_DIR, "labtool")
W = "/run/lab"
SRV_IP, CLI_IP, PORT, SINK = "10.9.0.2", "10.9.0.1", 9999, "10.9.0.2:7000"
SMAC, CMAC = "02:00:00:00:00:02", "02:00:00:00:00:01"
WIRE_PKT = 1400  # bytes, about one full KCP segment on the wire
HZ = os.sysconf("SC_CLK_TCK")


def cpu_layout():
    n = os.cpu_count()
    d = ("12,13", "14,15", "16-19") if n >= 20 else ("0,1", "2,3", "4-7") if n >= 8 else ("0,1", "2,3", "0-3") if n >= 4 else (f"0-{n-1}",) * 3
    return {k: os.environ.get(f"CPUS_{k}", v) for k, v in zip(("SRV", "CLI", "TOOL"), d)}


CPUS = cpu_layout()


def sh(cmd, check=True):
    r = subprocess.run(cmd, shell=isinstance(cmd, str), capture_output=True, text=True)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: exit {r.returncode}: {r.stderr.strip()}")
    return r.stdout


def binary(name):
    return os.path.join(BIN_DIR, f"paqet-{name}")


def describe(path):
    out = sh([path, "version"])
    commit = re.search(r"Git Commit:\s*(\S+)", out)
    return {"sha256": hashlib.sha256(open(path, "rb").read()).hexdigest(), "commit": commit[1] if commit else "unknown"}


class Link:
    """One emulated path. queue_ms is the bottleneck buffer in time; queue_packets overrides the whole netem limit
    (netem counts packets that are merely in flight, so the delay line has to fit in the limit as well)."""
    def __init__(self, rtt=20, loss=0.0, mbps=100, jitter=0, queue_ms=200, queue_packets=None):
        self.rtt, self.loss, self.mbps, self.jitter, self.queue_ms, self.queue_packets = rtt, loss, mbps, jitter, queue_ms, queue_packets

    @property
    def limit(self):
        if self.queue_packets: return self.queue_packets
        pps = self.mbps * 1e6 / 8 / WIRE_PKT
        return math.ceil(pps * (self.rtt / 2 + self.jitter * 3) / 1000) + max(50, math.ceil(pps * self.queue_ms / 1000))

    def netem(self, loss=None):
        j = f"{self.jitter}ms distribution normal" if self.jitter else ""
        return f"netem delay {self.rtt/2}ms {j} loss {self.loss if loss is None else loss}% limit {self.limit} rate {self.mbps}mbit"


def in_ns(ns, fn):
    """Runs fn with this thread's network namespace switched; the rest of the process is unaffected."""
    box = {}
    def body():
        try:
            with open(f"/var/run/netns/{ns}") as f: os.setns(f.fileno(), os.CLONE_NEWNET)
            box["v"] = fn()
        except Exception as e: box["e"] = e
    t = threading.Thread(target=body); t.start(); t.join()
    if "e" in box: raise box["e"]
    return box["v"]


def scrape(ns, port):
    """Metrics summed over labels, or {} when the build has no metrics endpoint or does not answer."""
    def get():
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics", timeout=3) as r: return r.read().decode()
    try: text = in_ns(ns, get)
    except Exception: return {}
    out = {}
    for l in text.splitlines():
        if l and l[0] != "#":
            k, v = l.rsplit(" ", 1); k = k.split("{")[0]
            out[k] = out.get(k, 0.0) + float(v)
    return out


def port_open(ns, port):
    import socket
    def go():
        with socket.create_connection(("127.0.0.1", port), 1): return True
    try: return in_ns(ns, go)
    except OSError: return False


class Proc:
    def __init__(self, ns, cpus, argv, log):
        self.log = log
        self.p = subprocess.Popen(["ip", "netns", "exec", ns, "taskset", "-c", cpus, *argv], stdout=open(log, "ab"), stderr=subprocess.STDOUT)
        self.pid = self.p.pid  # ip and taskset exec in place, so this is the pid of the program itself

    def alive(self): return self.p.poll() is None

    def ticks(self):
        try: f = open(f"/proc/{self.pid}/stat").read().rsplit(")", 1)[1].split()
        except OSError: return 0
        return int(f[11]) + int(f[12])

    def status_kb(self, key):
        try: m = re.search(rf"^{key}:\s+(\d+) kB", open(f"/proc/{self.pid}/status").read(), re.M)
        except OSError: return None
        return int(m[1]) if m else None

    def fds(self):
        try: return len(os.listdir(f"/proc/{self.pid}/fd"))
        except OSError: return None

    def stop(self, sig=signal.SIGKILL, wait=15):
        if self.alive(): self.p.send_signal(sig)
        try: self.p.wait(wait)
        except subprocess.TimeoutExpired: self.p.kill(); self.p.wait()

    def tail(self, n=2000):
        try: return open(self.log, errors="replace").read()[-n:]
        except OSError: return ""


class Lab:
    """Server, clients and traffic sink over one Link. Use as a context manager."""
    def __init__(self, link, logdir, kcp=None):  # kcp: extra transport.kcp settings for both ends
        self.link, self.logdir, self.key = link, logdir, secrets.token_hex(24)
        self.kcp = {"key": self.key, **(kcp or {})}
        self.server, self.clients, self.sink, self.tools = None, [], None, []
        self.srv_args = self.cli_args = None
        os.makedirs(W, mode=0o700, exist_ok=True); os.makedirs(logdir, exist_ok=True)

    def __enter__(self):
        self._down()
        for c in (
            "ip netns add cli", "ip netns add srv", "ip link add c0 type veth peer name s0",
            "ip link set c0 netns cli", "ip link set s0 netns srv",
            f"ip -n cli link set c0 address {CMAC}", f"ip -n srv link set s0 address {SMAC}",
            f"ip -n cli addr add {CLI_IP}/24 dev c0", f"ip -n srv addr add {SRV_IP}/24 dev s0",
            "ip -n cli link set lo up", "ip -n srv link set lo up", "ip -n cli link set c0 up", "ip -n srv link set s0 up",
            "ip netns exec cli ethtool -K c0 tso off gso off gro off", "ip netns exec srv ethtool -K s0 tso off gso off gro off",
            # keep the kernel out of the emulated TCP flows (the rules documented in the README)
            f"ip netns exec srv iptables -t raw -A PREROUTING -p tcp --dport {PORT} -j NOTRACK",
            f"ip netns exec srv iptables -t raw -A OUTPUT -p tcp --sport {PORT} -j NOTRACK",
            f"ip netns exec srv iptables -t mangle -A OUTPUT -p tcp --sport {PORT} --tcp-flags RST RST -j DROP",
            f"ip netns exec cli iptables -t mangle -A OUTPUT -p tcp --dport {PORT} --tcp-flags RST RST -j DROP"): sh(c)
        self.set_loss(None)
        self.sink = Proc("srv", CPUS["TOOL"], [LABTOOL, "serve", "-listen", SINK], f"{self.logdir}/sink.log")
        return self

    def __exit__(self, *a):
        for p in [*self.tools, *self.clients, self.server, self.sink]:
            if p: p.stop()
        self._down()

    def _down(self):
        for n in ("cli", "srv"): sh(["ip", "netns", "del", n], check=False)

    def set_loss(self, loss):
        """None restores the cell's own loss; 100 is a blackhole (raw injection bypasses netfilter, not the qdisc)."""
        for ns, dev in (("cli", "c0"), ("srv", "s0")):
            sh(f"ip netns exec {ns} tc qdisc {'change' if loss is not None else 'replace'} dev {dev} root {self.link.netem(loss)}")

    def set_client_link(self, up): sh(f"ip -n cli link set c0 {'up' if up else 'down'}")

    def shaper_drops(self):
        return sum(int(m) for ns, dev in (("cli", "c0"), ("srv", "s0"))
                   for m in re.findall(r"dropped (\d+)", sh(f"ip netns exec {ns} tc -s qdisc show dev {dev}")))

    def partial_uploads(self, n):
        """Bytes of n unfinished uploads that reached the sink. It logs each one when the server closes the connection,
        which takes the 12 s silence limit after the client has given the session up."""
        for _ in range(20):
            got = re.findall(r"^incomplete upload: (\d+) of", open(self.sink.log).read(), re.M)
            if len(got) >= n: break
            time.sleep(1)
        return sum(map(int, got))

    def _write(self, name, cfg):
        path = f"{W}/{name}.yaml"  # JSON is valid YAML
        with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f: f.write(json.dumps(cfg))
        return path

    def start_server(self, bin, accounts=0, extra=None, log="warn"):
        self.srv_args = dict(bin=bin, accounts=accounts, extra=extra, log=log)
        cfg = {"role": "server", "log": {"level": log}, "listen": {"addr": f":{PORT}"},
               "network": {"interface": "s0", "ipv4": {"addr": f"{SRV_IP}:{PORT}", "router_mac": CMAC}},
               "transport": {"protocol": "kcp", "kcp": self.kcp}, "metrics": {"listen": "127.0.0.1:9101"}, **(extra or {})}
        if accounts:
            cfg["accounts"] = {"enabled": True, "require": True, "list": [
                {"id": f"acct-{i}", "token_sha256": hashlib.sha256(self.token(i).encode()).hexdigest()} for i in range(accounts)]}
        self.server = Proc("srv", CPUS["SRV"], [bin, "run", "-c", self._write("srv", cfg)], f"{self.logdir}/srv.log")
        time.sleep(1)
        if not self.server.alive(): raise RuntimeError("server exited at start: " + self.server.tail())

    def token(self, i): return hashlib.sha256(f"{self.key}/{i}".encode()).hexdigest()

    def _client(self, i, bin, conn, account, extra, log):
        cfg = {"role": "client", "log": {"level": log}, "socks5": [{"listen": f"127.0.0.1:{1080+i}"}],
               "network": {"interface": "c0", "ipv4": {"addr": f"{CLI_IP}:0", "router_mac": SMAC}},
               "server": {"addr": f"{SRV_IP}:{PORT}"}, "transport": {"protocol": "kcp", "conn": conn, "kcp": self.kcp},
               "metrics": {"listen": f"127.0.0.1:{9200+i}"}, **(extra or {})}
        if account: cfg["account"] = {"id": f"acct-{i}", "token": self.token(i)}
        return Proc("cli", CPUS["CLI"], [bin, "run", "-c", self._write(f"cli{i}", cfg)], f"{self.logdir}/cli{i}.log")

    def start_clients(self, bin, n=1, conn=1, account=False, extra=None, log="warn", timeout=60):
        self.cli_args = dict(bin=bin, conn=conn, account=account, extra=extra, log=log)
        self.clients = [self._client(i, bin, conn, account, extra, log) for i in range(n)]
        t0 = time.time()
        for i, c in enumerate(self.clients):
            while not port_open("cli", 1080 + i):
                if not c.alive(): raise RuntimeError(f"client {i} exited at start: {c.tail()}")
                if time.time() - t0 > timeout: raise RuntimeError(f"client {i} not serving after {timeout} s")
                time.sleep(0.1)
        return time.time() - t0

    def restart_server(self): self.server.stop(); self.start_server(**self.srv_args)

    def respawn_client(self, i=0): self.clients[i] = self._client(i, **self.cli_args)

    def tool(self, *args, client=0):
        """Starts labtool in the client namespace; finish(proc) returns its JSON document."""
        n = len(self.tools)
        out = open(f"{W}/tool.{n}.json", "w+")
        p = subprocess.Popen(["ip", "netns", "exec", "cli", "taskset", "-c", CPUS["TOOL"], LABTOOL, args[0], "-socks", f"127.0.0.1:{1080+client}",
                              "-target", SINK, *map(str, args[1:])], stdout=out, stderr=subprocess.DEVNULL)
        p.out = out
        t = type("Tool", (), {"p": p, "stop": lambda s: (p.kill(), p.wait())})()
        self.tools.append(t)
        return t

    @staticmethod
    def finish(t, timeout=600):
        t.p.wait(timeout)
        t.p.out.seek(0)
        return json.loads(t.p.out.read().strip().splitlines()[-1])


def recovery(probes, t_fault, t_restore):
    """What a user would see around a fault: seconds from the restore to the first answered probe, from the fault to the
    same moment, and until the last failing probe. None = the path never came back while it was watched."""
    after = [p for p in probes if p["ok"] and p["done"] >= t_restore and p["t"] >= t_fault]
    if not after: return {"recovery_s": None, "outage_s": None, "last_fail_s": None}
    first = min(p["done"] for p in after)
    late = [p["t"] for p in probes if not p["ok"] and p["t"] > t_restore]
    return {"recovery_s": round(first - t_restore, 2), "outage_s": round(first - t_fault, 2), "last_fail_s": round(max(late) - t_restore, 2) if late else 0.0}


def jain(xs):
    s = sum(x * x for x in xs)
    return sum(xs) ** 2 / (len(xs) * s) if s else 0.0


def log(*a): print(time.strftime("%H:%M:%S"), *a, file=sys.stderr, flush=True)
