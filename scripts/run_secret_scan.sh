#!/usr/bin/env bash
# Fail closed on installer errors or findings; never print secret values.
set -euo pipefail
cd "$(dirname "$0")/.."

if [[ "$(uname -s)" != Linux || "$(uname -m)" != x86_64 ]]; then
  printf '%s\n' 'This pinned CI installer requires Linux x86_64.' >&2
  exit 2
fi

version=8.30.1
archive="gitleaks_${version}_linux_x64.tar.gz"
# From the official v8.30.1 release's linux_x64 artifact digest.
checksum=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' \
  --retry 2 --connect-timeout 15 --max-time 120 \
  "https://github.com/gitleaks/gitleaks/releases/download/v${version}/${archive}" \
  --output "$work/$archive"
printf '%s  %s\n' "$checksum" "$work/$archive" | sha256sum --check -
tar --extract --gzip --file "$work/$archive" --directory "$work" gitleaks

"$work/gitleaks" git --config .gitleaks.toml --gitleaks-ignore-path .gitleaksignore --log-opts=--all --redact=100 --no-banner .
