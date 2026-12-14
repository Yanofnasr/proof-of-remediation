#!/usr/bin/env bash
# Build on an isolated Linux AMD64 runner from the reviewed checkout.
set -euo pipefail
export LC_ALL=C
evidence=$(realpath -e -- "${1:?expected extracted demo evidence directory}")
mkdir -- "${2:?expected new output directory}"
out=$(realpath -e -- "$2")
root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
revision=$(git rev-parse HEAD)
[[ $revision == "${GITHUB_SHA:-$revision}" ]] || { echo "Unexpected source revision" >&2; exit 1; }
go mod download
go mod verify
git diff --exit-code HEAD -- go.mod go.sum
./scripts/install-tools.sh syft

for arch in amd64 arm64; do
  binary="remediation-linux-$arch"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -mod=readonly -trimpath -buildvcs=true -o "$out/$binary" ./cmd/remediation
  metadata=$(go version -m "$out/$binary")
  grep -Fq "vcs.revision=$revision" <<< "$metadata"
  grep -Fq 'vcs.modified=false' <<< "$metadata"
  (
    cd "$out"
    SYFT_CHECK_FOR_APP_UPDATE=false "$root/bin/tools/syft" -q scan "file:$binary" -o "cyclonedx-json=$binary.cdx.json"
    hash=$(sha256sum "$binary" | cut -d' ' -f1)
    jq -e --arg digest "sha256:$hash" '
      .bomFormat == "CycloneDX" and .metadata.component.version == $digest and
      any(.components[]; .name == "github.com/Yanofnasr/proof-of-remediation")' "$binary.cdx.json" >/dev/null
  )
done

# Recompute the timeline with the built CLI before packaging the public inputs.
cd "$evidence"
[[ ! -L sboms && ! -L watch ]] || exit 1
files=(collector.pub.pem policy.json npm-releases.json metrics.json watch.jsonl
  sboms/*.json watch/*.dsse.json {partial,verified,rollback,restored,visibility}.{dsse,result}.json)
for file in "${files[@]}"; do
  [[ -f $file && ! -L $file ]] || { echo "Expected regular evidence file: $file" >&2; exit 1; }
  case "$file" in
    sboms/*)
      hash=$(sha256sum "$file" | cut -d' ' -f1)
      [[ $file == "sboms/$hash.json" ]] || exit 1
      jq -e --arg pin "sha256:$hash" 'any(.artifacts[]; . == $pin)' policy.json >/dev/null ;;
    watch/*)
      [[ $file =~ ^watch/[0-9]{8}T[0-9]{6}\.[0-9]{9}Z\.dsse\.json$ ]] || exit 1 ;;
  esac
done
release_hash=$(sha256sum npm-releases.json | cut -d' ' -f1)
jq -e --arg rev "sha256:$release_hash" '.advisoryRevision == $rev' policy.json >/dev/null
"$out/remediation-linux-amd64" metrics --key collector.pub.pem --policy policy.json --sboms sboms \
  {partial,verified,rollback,restored,visibility}.dsse.json watch/*.dsse.json |
  jq -e --slurpfile saved metrics.json '. == $saved[0] and .regressions == 1 and .completedEpisodes == 2' >/dev/null
zip -q -X "$out/remediation-evidence.zip" "${files[@]}"

cd "$out"
sha256sum remediation-linux-* remediation-evidence.zip > SHA256SUMS
sha256sum --check SHA256SUMS
