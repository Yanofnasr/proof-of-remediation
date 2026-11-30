#!/usr/bin/env bash
# Install the pinned verification tools into the checkout's ignored bin directory.
set -euo pipefail
dest="$(cd "$(dirname "$0")/.." && pwd)/bin/tools"
mkdir -p "$dest"
work=$(mktemp -d "$dest/.install.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT

for tool in "$@"; do
  case "$tool" in
    kind)
      url=https://github.com/kubernetes-sigs/kind/releases/download/v0.31.0/kind-linux-amd64
      sha=eb244cbafcc157dff60cf68693c14c9a75c4e6e6fedaf9cd71c58117cb93e3fa ;;
    kubectl)
      url=https://dl.k8s.io/release/v1.35.0/bin/linux/amd64/kubectl
      sha=a2e984a18a0c063279d692533031c1eff93a262afcc0afdc517375432d060989 ;;
    syft)
      url=https://github.com/anchore/syft/releases/download/v1.42.1/syft_1.42.1_linux_amd64.tar.gz
      sha=989ded4e772810f93de6ccdc4512f79a6dabb5fb2dd2a9ffc72a80c955e6125a ;;
    cosign)
      url=https://github.com/sigstore/cosign/releases/download/v3.1.6/cosign-linux-amd64
      sha=318a99ade4156a0c4113aa983b46c0a0830fa7896a096c63121ee47b610a94c6 ;;
    *) echo "Unsupported tool: $tool" >&2; exit 1 ;;
  esac
  if [[ $(uname -sm) != 'Linux x86_64' ]]; then
    command -v "$tool" >/dev/null || { echo "Install $tool for this platform." >&2; exit 1; }
    continue
  fi
  binary_sha=$sha
  if [[ $tool == syft ]]; then binary_sha=e76aced9d753d5e529c00f15d6ef75593dadc8258e04609415915b64de32db10; fi
  if [[ -x "$dest/$tool" ]] && echo "$binary_sha  $dest/$tool" | sha256sum --status -c -; then
    continue
  fi
  system_tool=$(type -P "$tool" || true)
  if [[ -n $system_tool ]] && echo "$binary_sha  $system_tool" | sha256sum --status -c -; then
    cp "$system_tool" "$work/$tool"
  else
    curl -fLsS --retry 3 --proto '=https' --proto-redir '=https' "$url" -o "$work/download"
    echo "$sha  $work/download" | sha256sum -c -
    if [[ $tool == syft ]]; then
      tar -xOzf "$work/download" syft > "$work/$tool"
    else
      mv "$work/download" "$work/$tool"
    fi
  fi
  echo "$binary_sha  $work/$tool" | sha256sum -c -
  chmod 755 "$work/$tool"
  mv -f "$work/$tool" "$dest/$tool"
done
