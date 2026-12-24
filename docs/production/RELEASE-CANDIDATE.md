# Release candidates

No tag or release is created by anything described here except a tag pushed on purpose by the owner.

## Building one

`release-candidate.yml` (manual, with a version; on `dev/**` also when the build itself changes) calls
`build-binaries.yml`, which `build-release.yml` uses for tags too. One run leaves these artifacts:

- `release-bundle`: archives for Linux (amd64, arm64, arm32, mips, mipsle, mips64, mips64le; static musl), macOS (amd64, arm64,
  not signed) and Windows (amd64); an SPDX SBOM for each; `BINARIES.sha256`, `SHA256SUMS`, and `MANIFEST.json`, which lists what is **missing**;
- `provenance`: the Sigstore bundle. Check with `gh attestation verify FILE --repo OWNER/REPO`.

A platform that fails to build makes the run red. The other platforms are still bundled and attested so that they can be
tested. A tagged release publishes nothing unless the manifest has no missing platform.

Version, commit and commit time are embedded (`paqet version`). Go, libpcap and the cross compilers are pinned by checksum
or digest, archives carry the commit time, and CI builds the Linux binary twice and compares the bytes. Not pinned: the Alpine
packages flex, bison, make and linux-headers inside the cross-compiler images, and the hosted macOS and Windows images.

## Container image

`container.yml` builds the image once, moves verified data through client and server containers with only `NET_RAW`, scans it,
and pushes that same image as `sha-<full commit>`. Deploy by the digest from the job summary or the `image-digest` artifact.
`1.3.0-rc.1` was overwritten on every push until this change, so that tag identifies nothing; do not deploy it.
The vulnerability gate covers High and Critical findings that have a fix. Findings without a fix are listed in the job summary.

## Why the first releases failed

Runs 48670540132 (`v1.1.0-rc.1`) and 48670539903 (`v1.2.0-canary.1`), both on tags:

1. **Windows did not compile** (both runs): `internal/metrics/process.go` uses `syscall.Getrusage` without a build constraint.
   CI never built for Windows. This is a product defect; the workflow cannot fix it.
2. **macOS runners were never acquired** (first run only): two macOS jobs per tag, two tags at once. Both architectures now
   build in one job.

Publishing correctly did not happen because a platform was missing. Defects in the workflow itself, now fixed: candidates would
have been published as final releases, every job had a write token, Go was resolved to the newest patch at run time, libpcap was
downloaded unverified, builder images were mutable tags, the build time was the wall clock, and there were no checksums, SBOMs or provenance.

## Gates

| Gate | Where |
|---|---|
| gofmt, vet, staticcheck (shrinking baseline), module integrity, shellcheck, actionlint | `ci.yml` lint |
| race tests, fuzzing, performance gate | `ci.yml` test, perf-gate |
| govulncheck, dependency review | `ci.yml` dependencies |
| alert rules and their unit tests, metric names, chart | `ci.yml` deploy-artifacts |
| secret scan | `ci.yml` secrets |
| reproducible build, SBOM, checksums | `ci.yml` build |
| old and new releases talk to each other | `ci.yml` interop |
| accounts, strict profile, node API on the raw path | `lab-acceptance.yml` |
| tunnel through the built image, image scan | `container.yml` |
| comparison with earlier builds | `lab-matrix.yml` |
| 72 h soak | [SOAK-72H.md](SOAK-72H.md): PENDING — EXPLICITLY DEFERRED BY OWNER |

@RC_RESULT@
