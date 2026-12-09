#!/usr/bin/env python3
"""End-to-end exit-selection test (runs inside the lab container, real engines).
Roles (argv[1]):  exitsrv  (in srv ns: fake SOCKS5 exits + echo target)
                  test     (in cli ns: drives the client SOCKS + control socket)
The echo target answers with the peer IP it sees; each exit binds a different
source IP, so the answer proves which exit carried the connection."""
import socket, struct, sys, threading, json, time, os, http.client

TARGET = ("10.9.0.2", 7001)
EXITS = {"gb2": ("127.0.0.1", 28321, "10.9.0.3"), "gb3": ("127.0.0.1", 28322, "10.9.0.4")}
CTL = "/run/lab/ctl.sock"

def recvn(s, n):
    b = b""
    while len(b) < n:
        c = s.recv(n - len(b))
        if not c: raise EOFError
        b += c
    return b

def pipe(a, b):
    try:
        while True:
            d = a.recv(4096)
            if not d: break
            b.sendall(d)
    except Exception: pass
    for s in (a, b):
        try: s.shutdown(socket.SHUT_RDWR)
        except Exception: pass

def socks_exit(port, src, log):
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", port)); ls.listen(64)
    def handle(c):
        try:
            recvn(c, 2); recvn(c, ord(recvn(c, 0) or b"\0") if False else 0)
        except Exception: pass
    def h(c):
        try:
            v, n = struct.unpack("BB", recvn(c, 2)); recvn(c, n); c.sendall(b"\x05\x00")
            v, cmd, _, at = struct.unpack("BBBB", recvn(c, 4))
            if at == 3:
                l = ord(recvn(c, 1)); host = recvn(c, l).decode()
            elif at == 1: host = socket.inet_ntoa(recvn(c, 4))
            else: host = "?"
            p = struct.unpack("!H", recvn(c, 2))[0]
            log.append((port, host, p, at))
            r = socket.socket(); r.bind((src, 0)); r.settimeout(5)
            r.connect((host, p)); r.settimeout(None)
            c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            threading.Thread(target=pipe, args=(c, r), daemon=True).start(); pipe(r, c)
        except Exception:
            try: c.sendall(b"\x05\x05\x00\x01\x00\x00\x00\x00\x00\x00")
            except Exception: pass
        c.close()
    while True:
        c, _ = ls.accept(); threading.Thread(target=h, args=(c,), daemon=True).start()

def echo_target():
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ls.bind(TARGET); ls.listen(256)
    def h(c, peer):
        try:
            while True:
                d = c.recv(64)
                if not d: break
                c.sendall(peer[0].encode() + b"\n")
        except Exception: pass
        c.close()
    while True:
        c, a = ls.accept(); threading.Thread(target=h, args=(c, a), daemon=True).start()

def exitsrv():
    log = []
    for tag, (h, p, src) in EXITS.items():
        threading.Thread(target=socks_exit, args=(p, src, log), daemon=True).start()
    threading.Thread(target=echo_target, daemon=True).start()
    while True: time.sleep(3600)

# ---------------- test side ----------------
class UHTTP(http.client.HTTPConnection):
    def __init__(self): super().__init__("x"); 
    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX); self.sock.connect(CTL)

def ctl(method, path, body=None):
    c = UHTTP(); c.request(method, path, json.dumps(body) if body is not None else None)
    r = c.getresponse(); d = r.read(); c.close()
    return r.status, json.loads(d)

def socks_connect(host, port, exit=None, timeout=15):
    s = socket.create_connection(("127.0.0.1", 1080), timeout=timeout)
    if exit:
        s.sendall(b"\x05\x01\x02"); r = recvn(s, 2)
        if r != b"\x05\x02": raise RuntimeError("override method refused %r" % r)
        s.sendall(b"\x01\x04exit" + bytes([len(exit)]) + exit.encode())
        if recvn(s, 2)[1] != 0: raise RuntimeError("override auth refused")
    else:
        s.sendall(b"\x05\x01\x00"); recvn(s, 2)
    hb = host.encode()
    s.sendall(b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", port))
    h = recvn(s, 4)
    if h[1] != 0: raise ConnectionError("socks rep %d" % h[1])
    recvn(s, {1: 6, 4: 18}[h[3]])
    return s

def who(s):
    s.sendall(b"?"); s.settimeout(10); return recvn_line(s)

def recvn_line(s):
    b = b""
    while not b.endswith(b"\n"):
        c = s.recv(1)
        if not c: raise EOFError
        b += c
    return b.decode().strip()

res = []
def check(name, ok, detail=""):
    res.append({"test": name, "ok": bool(ok), "detail": str(detail)})
    print(("PASS " if ok else "FAIL ") + name, detail, flush=True)

def test(phase):
    t = TARGET
    if phase == "main":
        st, ex = ctl("GET", "/v1/exits")
        tags = sorted(e["tag"] for e in ex["exits"])
        check("exit list authorised", tags == ["de", "gb2", "gb3"], tags)
        check("upstream addresses not disclosed", "127.0.0.1" not in json.dumps(ex), "")
        st, r = ctl("POST", "/v1/exit", {"tag": "nope"}); check("unknown exit rejected client-side", st == 400, r)
        st, r = ctl("POST", "/v1/exit", {"tag": "gb2"}); check("select gb2", st == 200, r)
        s = socks_connect(*t); check("new conn uses gb2", who(s) == "10.9.0.3")
        A = s
        st, r = ctl("POST", "/v1/exit", {"tag": "gb3", "reset": False})
        B = socks_connect(*t)
        check("after change: NEW conn uses gb3", who(B) == "10.9.0.4")
        check("after change: EXISTING conn keeps gb2", who(A) == "10.9.0.3")
        D = socks_connect(*t, exit="de"); check("per-connection override (de) independent of global", who(D) == "10.9.0.2")
        C = socks_connect(*t); check("global unchanged by override", who(C) == "10.9.0.4")
        st, r = ctl("POST", "/v1/exit", {"tag": "gb2", "reset": True})
        check("reset reports closed streams", st == 200 and r["streams_closed"] >= 3, r)
        try:
            A.settimeout(5); A.sendall(b"?"); d = A.recv(10); closed = (d == b"")
        except Exception: closed = True
        check("reset closes existing connections", closed)
        E = socks_connect(*t); check("post-reset new conn uses gb2", who(E) == "10.9.0.3")
        # denylist: loopback destination through every exit
        for ex_ in (None, "de", "gb3"):
            try:
                x = socks_connect("127.0.0.1", 22, exit=ex_ or "gb2"); x.close(); ok = False
            except ConnectionError: ok = True
            except Exception as e: ok = True
            check("loopback destination refused via %s" % (ex_ or "gb2"), ok)
        try:
            x = socks_connect("localhost", 22, exit="gb2"); ok = False
        except Exception: ok = True
        check("localhost name refused", ok)
        st, stt = ctl("GET", "/v1/status")
        check("status counters", stt["streams_opened"] >= 5 and stt["exit_changes"] >= 3, {k: stt[k] for k in ("streams_opened","streams_failed","exit_changes")})
    elif phase == "cap":
        held = []; busy = 0
        for i in range(14):
            try: held.append(socks_connect(*t, exit="gb2"))
            except Exception: busy += 1
        check("max_streams=8 enforced (>=5 of 14 refused)", busy >= 5 and len(held) <= 9, "held=%d refused=%d" % (len(held), busy))
        for h in held: h.close()
        time.sleep(1)
        x = socks_connect(*t, exit="gb2"); check("capacity returns after close", who(x) in ("10.9.0.3",)); x.close()
    elif phase == "private":
        try:
            x = socks_connect(*t, exit="gb2"); ok = False
        except Exception: ok = True
        check("deny_private refuses RFC1918 target through exit", ok)
    elif phase == "recover":
        t0 = time.time(); x = None
        while time.time() - t0 < 90:
            try: x = socks_connect(*t); break
            except Exception: time.sleep(2)
        check("after server restart: session recovers", x is not None, "%.0fs" % (time.time() - t0))
        check("after server restart: exit selection retained", x is not None and who(x) == "10.9.0.3")
    json.dump(res, open("/results/exits-e2e-%s.json" % phase, "w"), indent=1)
    sys.exit(0 if all(r["ok"] for r in res) else 1)

if __name__ == "__main__":
    if sys.argv[1] == "exitsrv": exitsrv()
    else: test(sys.argv[2])
