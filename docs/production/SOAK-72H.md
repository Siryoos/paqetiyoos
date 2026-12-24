# 72-hour soak

**Status: PENDING — EXPLICITLY DEFERRED BY OWNER.** Nothing below, including the preliminary run, is a substitute.

## What it does

`lab/soak72.sh` runs one exact binary as server and as four account clients (two transport connections each) on the raw
packet path between two network namespaces: 90 ms RTT, 0.2% loss, 100 Mbit/s, AES-GCM, replay guard. Each cycle:

1. downloads, uploads and many short streams, all verified by SHA-256;
2. one fault under load, with 200 ms probes that time the recovery;
3. a clean transfer that must succeed;
4. a quiet period, after which RSS, goroutines and descriptors are recorded.

Faults: server SIGKILL, server SIGTERM, client SIGKILL (first cycles, then one a day so that leak trends get long
uninterrupted segments), outages of 5, 20 and 60 s, link down 4 s, a 5% loss episode, idle.

| Requirement | Mechanism |
|---|---|
| Artifact selection and identity | `--sha256` and `--commit` must match the binary or nothing starts; the workflow also verifies the build attestation |
| Resource budget | systemd scope with `MemoryMax`, no swap and `CPUQuota`; caps on evidence size and free disk |
| Failure detection | process death, checksum mismatch, failed transfers outside faults, slow recovery, growth and trend limits |
| Evidence | events, loads, samples, quiet points, logs, `report.md`, `SHA256SUMS`, one tarball |
| Cleanup | namespaces, configurations and the binary are removed on every exit; evidence stays |

The criteria are constants at the top of `lab/soak72.py` and are copied into `start.json` before the first transfer. The
verdict PASS exists only for at least 72 configured and 72 observed hours. Shorter runs report `PRELIMINARY`.

## Running it on a dedicated remote host

Needs root, Linux with `sch_netem`, systemd, Python 3.12 or later, 4 CPUs, 8 GB RAM and 5 GB of free disk. Not a hosted
runner (jobs end after 6 h), not a workstation, and no host that serves customers.

    # on the operator's machine: fetch and verify the candidate
    gh run download RC_RUN_ID -n candidate-linux -D rc && (cd rc && sha256sum -c SHA256SUMS-linux)
    gh attestation verify rc/paqet-linux-amd64-VERSION.tar.gz --repo OWNER/REPO \
      --signer-workflow OWNER/REPO/.github/workflows/build-binaries.yml --source-digest FULL_COMMIT
    # copy rc/, a checkout of lab/ and the labtool binary (artifact lab-binaries) to the host, then on the host:
    sudo LAB_FORCE_SETUP=1 lab/setup-runner.sh DIR_WITH_LABTOOL
    sudo systemd-run --unit=paqet-soak --collect /opt/soak72.sh run --bin /srv/soak/paqet_linux_amd64 \
      --sha256 SHA256 --commit FULL_COMMIT --hours 72 --out /srv/soak/run1
    /opt/soak72.sh report /srv/soak/run1        # at any time
    sudo /opt/soak72.sh stop /srv/soak/run1     # ends as INTERRUPTED

SHA256 is the value for `paqet_linux_amd64` in `BINARIES-linux.sha256`; FULL_COMMIT is in `MANIFEST-linux.json`.

## Preliminary run

Workflow `soak.yml`, at most 5 h. It proves that the driver, the fault injection and the report work and that nothing
breaks quickly. It cannot show slow leaks.

@SOAK_RESULT@
