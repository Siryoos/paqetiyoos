#!/usr/bin/env python3
"""Start the real paqet binary with the configuration the chart renders.

Runs inside the image (Dockerfile stage chart-check), as root. For the default
and the staging values it recreates the mounts and environment of the rendered
pods, then requires that
  - the server becomes ready and answers its node API,
  - the test Job's own provisioning command creates the account,
  - the server exits within the pod's grace period on SIGTERM,
  - the client accepts its configuration (/livez is served only after that),
  - the server refuses the same configuration with TLS switched off.
It does not test the tunnel; lab/container_smoke.sh does.
"""
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

import yaml

ROOT = pathlib.Path(__file__).resolve().parents[2]
CHART = ROOT / "deploy/helm/paqet"
STAGING = ROOT / "deploy/kubernetes/packetuse/values-staging.yaml"
ENTRYPOINT = "/usr/local/bin/paqet-entrypoint.sh"
WORK = pathlib.Path(tempfile.mkdtemp())
SECRETS = WORK / "secrets"


def out(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def render(addr, *args):
    docs = yaml.safe_load_all(out(
        "helm", "template", "paqet", str(CHART), "-n", "packetuse",
        "--set", f"client.serverAddress={addr}:9999", *args))
    return {(d["kind"], d["metadata"]["name"]): d for d in docs if d}


def mount(objs, pod, container):
    """Create the container's volume mounts as plain files; return its environment."""
    vols = {v["name"]: v for v in pod["volumes"]}
    shutil.rmtree("/etc/paqet", ignore_errors=True)
    for m in container["volumeMounts"]:
        v, dst = vols[m["name"]], pathlib.Path(m["mountPath"])
        if "configMap" in v:
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_text(objs["ConfigMap", v["configMap"]["name"]]["data"][m["subPath"]])
        elif "secret" in v:
            src = SECRETS / v["secret"]["secretName"]
            shutil.copytree(src, dst)
            keys = [i["key"] for i in v["secret"].get("items", [])]
            for f in dst.iterdir():
                if keys and f.name not in keys:
                    f.unlink()
        elif str(dst) != "/tmp":
            shutil.rmtree(dst, ignore_errors=True)
            dst.mkdir(parents=True)
    env = {e["name"]: e["value"] for e in container.get("env", [])}
    # The build sandbox has its own interface name and may have no gateway.
    env.update(PAQET_INTERFACE=IFACE, PAQET_ROUTER_MAC="02:00:00:00:00:01")
    return {**os.environ, **env}


def container(pod, name):
    return next(c for c in pod.get("initContainers", []) + pod["containers"] if c["name"] == name)


def start(env):
    log = open(WORK / "log", "w+")
    return subprocess.Popen([ENTRYPOINT], env=env, stdout=log, stderr=subprocess.STDOUT), log


def wait_http(proc, log, path, seconds):
    end = time.time() + seconds
    while time.time() < end and proc.poll() is None:
        try:
            if urllib.request.urlopen(f"http://127.0.0.1:8080{path}", timeout=1).status == 200:
                return
        except (urllib.error.URLError, OSError):
            time.sleep(0.2)
    code = proc.poll()
    proc.kill()
    log.seek(0)
    sys.exit(f"FAIL: {path} not served (exit code {code})\n{log.read()}")


def check(label, addr, *args):
    objs = render(addr, *args)
    # The test Job is rendered with the staging fixture for its provisioning step.
    job = render(addr, *args, "--set", "testServer.enabled=true,testJob.enabled=true")["Job", "paqet-test-tunnel"]
    server = objs["Deployment", "paqet-server"]["spec"]["template"]["spec"]
    client = objs["Deployment", "paqet-client"]["spec"]["template"]["spec"]

    env = mount(objs, server, container(server, "paqet"))
    proc, log = start(env)
    wait_http(proc, log, "/readyz", 20)
    print(f"ok {label}: server ready")

    pod = job["spec"]["template"]["spec"]
    step = container(pod, "provision")
    mount(objs, pod, step)
    home = WORK / "home"
    home.mkdir(exist_ok=True)
    svc = objs["Service", "paqet-server-node-api"]
    host, port = f"{svc['metadata']['name']}.packetuse.svc", svc["spec"]["ports"][0]["port"]
    (home / ".curlrc").write_text(f'resolve = "{host}:{port}:127.0.0.1"\n')
    # curl ignores .curlrc only with -q; -K adds to it.
    r = subprocess.run([*step["command"], *step["args"]], env={**os.environ, "HOME": str(home)},
                       capture_output=True, text=True, timeout=90)
    if r.returncode:
        log.seek(0)
        sys.exit(f"FAIL {label}: provisioning: {r.stderr}\n{log.read()}")
    account = objs["ConfigMap", "paqet-client-config"]["data"]["config.yaml.tmpl"].split("account:")[1].split('"')[1]
    token = (SECRETS / "paqet-node-api/token").read_text().strip()
    got = json.loads(out("curl", "-fsS", "--resolve", f"{host}:{port}:127.0.0.1", "--cacert",
                         str(SECRETS / "paqet-node-api/tls.crt"), "-H", f"Authorization: Bearer {token}",
                         f"https://{host}:{port}/v1/accounts/{account}"))
    if got["status"] != "active":
        sys.exit(f"FAIL {label}: account status {got['status']}")
    print(f"ok {label}: node API over TLS, account provisioned")

    grace, t = server["terminationGracePeriodSeconds"], time.time()
    proc.terminate()
    proc.wait(timeout=grace)
    print(f"ok {label}: server stopped in {time.time() - t:.1f}s, grace period {grace}s")

    proc, log = start(mount(objs, client, container(client, "paqet")))
    wait_http(proc, log, "/livez", 20)
    proc.kill()
    proc.wait()
    print(f"ok {label}: client configuration accepted")

    env = mount(objs, server, container(server, "paqet"))
    tmpl = pathlib.Path("/etc/paqet/config.yaml.tmpl")
    text = tmpl.read_text()
    changed = text.replace("tls:\n    enabled: true", "tls:\n    enabled: false")
    if changed == text:
        sys.exit("FAIL: negative control did not change the configuration")
    tmpl.write_text(changed)
    r = subprocess.run([ENTRYPOINT], env=env, capture_output=True, text=True, timeout=20)
    if r.returncode == 0 or "requires transport.tls" not in r.stdout + r.stderr:
        sys.exit(f"FAIL {label}: configuration without TLS was not refused\n{r.stdout}{r.stderr}")
    print(f"ok {label}: refused without TLS")


route = json.loads(out("ip", "-j", "-4", "route", "show", "default"))
links = [a for a in json.loads(out("ip", "-j", "-4", "addr", "show")) if a["ifname"] != "lo" and a["addr_info"]]
if not links:
    sys.exit("FAIL: no network interface; run with networking")
IFACE = route[0]["dev"] if route else links[0]["ifname"]
ADDR = next(a["addr_info"][0]["local"] for a in links if a["ifname"] == IFACE)
subprocess.run(["bash", str(ROOT / "deploy/kubernetes/packetuse/create-secrets.sh")], check=True,
               env={**os.environ, "OUTPUT_DIR": str(SECRETS)})
check("defaults", ADDR)
check("staging", ADDR, "-f", str(STAGING))
