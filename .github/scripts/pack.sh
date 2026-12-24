#!/usr/bin/env bash
# Packs one binary with the README and example configuration into a byte-reproducible archive.
# usage: pack.sh BINARY OUTPUT.tar.gz|OUTPUT.zip      (needs SOURCE_DATE_EPOCH)
set -euo pipefail
bin=$1 out=$(realpath -m "$2"); mkdir -p "$(dirname "$out")"
exec python3 - "$bin" "$out" <<'PY'
import gzip, io, os, sys, tarfile, time, zipfile
binary, out = sys.argv[1:]; epoch = int(os.environ["SOURCE_DATE_EPOCH"])
files = [(os.path.basename(binary), binary, 0o755)] + [(p, p, 0o644) for p in ("README.md", "example/client.yaml.example", "example/server.yaml.example")]
if out.endswith(".zip"):
    files.append(("install.ps1", "windows/install.ps1", 0o644))
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, path, mode in files:
            i = zipfile.ZipInfo(name, time.gmtime(epoch)[:6]); i.external_attr = (0o100000 | mode) << 16; i.create_system = 3; i.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(i, open(path, "rb").read())
else:
    with open(out, "wb") as raw, gzip.GzipFile("", "wb", 9, raw, mtime=epoch) as g, tarfile.open(fileobj=g, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name, path, mode in files:
            data = open(path, "rb").read(); i = tarfile.TarInfo(name); i.size, i.mode, i.mtime = len(data), mode, epoch
            t.addfile(i, io.BytesIO(data))
PY
