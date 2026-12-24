#!/usr/bin/env bash
# Installs pinned CI tools into $RUNNER_TEMP/tools and puts them on PATH. usage: get-tool.sh name...
# Every download is checked against a sha256 recorded here; a changed upstream file stops the job.
set -euo pipefail
gh=https://github.com
declare -A TOOLS=(
  [shellcheck]="$gh/koalaman/shellcheck/releases/download/v0.12.0/shellcheck-v0.12.0.linux.x86_64.tar.gz 11b3672390576d2dc9d7172d52d51a90f917100b07e0f840a1a96bcc6bc9294e"
  [actionlint]="$gh/rhysd/actionlint/releases/download/v1.7.12/actionlint_1.7.12_linux_amd64.tar.gz 8aca8db96f1b94770f1b0d72b6dddcb1ebb8123cb3712530b08cc387b349a3d8"
  [syft]="$gh/anchore/syft/releases/download/v1.58.0/syft_1.58.0_linux_amd64.tar.gz 8bf6b1b9f1cd0b9eaca595f8f4b45f5d2815850a5b0f78d31fac0023772d24e8"
  [grype]="$gh/anchore/grype/releases/download/v0.124.0/grype_0.124.0_linux_amd64.tar.gz eac3d7bfde660dcf286c32da3e470e1dd957fe5fe31bf4b32967587b35fb28fe"
  [promtool]="$gh/prometheus/prometheus/releases/download/v2.55.1/prometheus-2.55.1.linux-amd64.tar.gz 19700bdd42ec31ee162e4079ebda4cd0a44432df4daa637141bdbea4b1cd8927"
  [kubeconform]="$gh/yannh/kubeconform/releases/download/v0.6.7/kubeconform-linux-amd64.tar.gz 95f14e87aa28c09d5941f11bd024c1d02fdc0303ccaa23f61cef67bc92619d73"
  [helm]="https://get.helm.sh/helm-v3.17.0-linux-amd64.tar.gz fb5d12662fde6eeff36ac4ccacbf3abed96b0ee2de07afdde4edb14e613aee24"
)
dir=${RUNNER_TEMP:?}/tools; mkdir -p "$dir"
for t in "$@"; do
  read -r url sum <<<"${TOOLS[$t]}"
  tmp=$(mktemp -d)
  curl -sSfL --retry 3 --retry-all-errors -o "$tmp/a.tgz" "$url"
  echo "$sum  $tmp/a.tgz" | sha256sum -c --quiet
  mkdir "$tmp/x"; tar -xzf "$tmp/a.tgz" -C "$tmp/x"
  install -m 0755 "$(find "$tmp/x" -type f -name "$t" | head -1)" "$dir/$t"
  rm -rf "$tmp"
done
echo "$dir" >> "${GITHUB_PATH:?}"
