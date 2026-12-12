#!/usr/bin/env bash
# Run only against the new, disposable kind cluster created here.
set -euo pipefail
umask 077
root=$(cd "$(dirname "$0")/.." && pwd)
cli=${1:-"$root/bin/remediation"}
for tool in kind kubectl docker go jq syft python3 sha256sum curl; do
  command -v "$tool" >/dev/null || { echo "Missing executable: $tool" >&2; exit 1; }
done
[[ -x "$cli" ]] || { echo "Build the CLI with make build first." >&2; exit 1; }
cli=$(cd "$(dirname "$cli")" && pwd)/$(basename "$cli")
work=$(mktemp -d)
cluster="remediation-$(python3 -c 'import secrets; print(secrets.token_hex(6))')"
context="kind-$cluster"
export KUBECONFIG="$work/admin.kubeconfig"
created=false
watch_pid=
stop_watch() {
  if [[ -n $watch_pid ]]; then
    kill "$watch_pid" 2>/dev/null || true
    wait "$watch_pid" 2>/dev/null || true
    watch_pid=
  fi
}
cleanup() {
  local status=$?
  stop_watch
  if [[ $created == true ]]; then
    kind delete cluster --name "$cluster" --kubeconfig "$KUBECONFIG" || status=1
  fi
  rm -rf -- "$work" || status=1
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
if [[ -n ${DEMO_OUTPUT:-} ]]; then
  output=$DEMO_OUTPUT
  mkdir -- "$output"
else
  output=$(mktemp -d "${TMPDIR:-/tmp}/remediation-evidence.XXXXXXXX")
fi
output=$(cd "$output" && pwd)
echo "Evidence directory: $output"
mkdir "$output/sboms"
sources="$output/npm-releases.json"
cp "$root/demo/npm-releases.json" "$sources"
for role in affected fixed; do
  url=$(jq -er --arg role "$role" '.releases[$role].tarball' "$sources")
  curl --fail --silent --show-error --proto '=https' --retry 2 --max-time 60 --max-filesize 2097152 \
    --output "$work/$role.tgz" "$url"
done
existing=$(kind get clusters)
if grep -Fxq "$cluster" <<<"$existing"; then echo "Cluster name already exists" >&2; exit 1; fi
created=true
kind create cluster --name "$cluster" --kubeconfig "$KUBECONFIG" --wait 120s \
  --image kindest/node:v1.35.0@sha256:4613778f3cfcd10e615029370f5786704559103cf27bef934597ba562b269661
node="$cluster-control-plane"
k() { kubectl --context "$context" "$@"; }
ns() { k --namespace remediation-demo "$@"; }
k create namespace remediation-demo
k apply -f "$root/demo/access.yaml"

# Replace administrator credentials with a short-lived, read-only identity.
ns create token collector --duration=1h >"$work/token"
k config view --minify --flatten --raw -o json |
  jq --rawfile token "$work/token" '.users = [{name:"collector", user:{token:($token | rtrimstr("\n"))}}] |
    .contexts[0].context.user = "collector"' >"$work/reader.kubeconfig"

arch=$(k get node "$node" -o jsonpath='{.status.nodeInfo.architecture}')
CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags="-s -w" \
  -o "$work/service" "$root/demo/fixture/main.go"
declare -A image_digest sbom_digest
package=$(jq -er '"pkg:npm/" + .name' "$sources")
for role in affected fixed; do
  version=$(jq -er --arg role "$role" '.releases[$role].version' "$sources")
  archive="$work/service-$version.tar"
  image_digest[$role]=$(python3 "$root/demo/fixture/image.py" "$work/service" "$arch" \
    "$sources" "$role" "$work/$role.tgz" "$archive")
  SYFT_CHECK_FOR_APP_UPDATE=false syft -q scan "oci-archive:$archive" -o "cyclonedx-json=$work/bom"
  jq -e --arg v "$version" --arg p "$package" 'any(.components[]; .purl == ($p + "@" + $v) and .version == $v)' \
    "$work/bom" >/dev/null
  hash=$(sha256sum "$work/bom" | cut -d' ' -f1)
  sbom_digest[$role]="sha256:$hash"
  mv "$work/bom" "$output/sboms/$hash.json"
  docker exec -i "$node" ctr -n k8s.io images import - <"$archive"
  docker exec "$node" ctr -n k8s.io images tag "example.invalid/remediation/service:$version" \
    "example.invalid/remediation/service@${image_digest[$role]}"
done
uid=$(k get namespace kube-system -o jsonpath='{.metadata.uid}')
release_digest=$(sha256sum "$sources" | cut -d' ' -f1)
jq --arg revision "sha256:$release_digest" --arg uid "$uid" --arg p "$package" --arg old "${image_digest[affected]}" --arg fixed "${image_digest[fixed]}" \
  --arg oldBom "${sbom_digest[affected]}" --arg fixedBom "${sbom_digest[fixed]}" '{
    policyRevision:"demo-v2", advisoryRevision:$revision, advisory:.advisory, clusterUID:$uid, namespace:"remediation-demo", deployments:["api","scheduler","worker"],
    package:$p, affectedVersion:.releases.affected.version, fixedVersion:.releases.fixed.version, maxAgeSeconds:900,
    artifacts:{($old):$oldBom,($fixed):$fixedBom}
  }' "$sources" >"$output/policy.json"
old_image="example.invalid/remediation/service@${image_digest[affected]}"
fixed_image="example.invalid/remediation/service@${image_digest[fixed]}"
for workload in api scheduler worker; do
  image=$fixed_image
  replicas=1
  if [[ $workload == worker ]]; then image=$old_image; fi
  if [[ $workload == api ]]; then replicas=2; fi
  ns create deployment "$workload" --replicas="$replicas" --image="$image" --dry-run=client -o json |
    jq '.spec.template.spec |= (.automountServiceAccountToken=false |
      .securityContext={runAsNonRoot:true,seccompProfile:{type:"RuntimeDefault"}} |
      .containers[0] |= (.name="service" | .imagePullPolicy="Never" |
        .securityContext={allowPrivilegeEscalation:false,readOnlyRootFilesystem:true,capabilities:{drop:["ALL"]}}))' | ns create -f -
done
settle() {
  ns rollout status "deployment/$1" --timeout=120s
  # rollout status can complete while old replicas are still terminating.
  local deadline=$((SECONDS + 60)) replicas
  replicas=$(ns get deployment "$1" -o jsonpath='{.spec.replicas}')
  until ns get pods -l "app=$1" -o json | jq -e --argjson count "$replicas" '(.items | length) == $count and
      all(.items[]; .metadata.deletionTimestamp == null and .status.containerStatuses[0].ready == true)' >/dev/null; do
    if (( SECONDS >= deadline )); then echo "Timed out waiting for $1 to settle" >&2; return 1; fi
    sleep 1
  done
}
for workload in api scheduler worker; do settle "$workload"; done

"$cli" keygen --private "$work/collector.key" --public "$output/collector.pub.pem"
verify() {
  KUBECONFIG=/dev/null "$cli" verify --bundle "$1" --key "$2" --policy "$output/policy.json" --sboms "$output/sboms"
}
capture() {
  local scenario=$1 expected=$2
  "$cli" collect --context "$context" --kubeconfig "$work/reader.kubeconfig" --policy "$output/policy.json" \
    --key "$work/collector.key" --sboms "$output/sboms" --out "$output/$scenario.dsse.json"
  verify "$output/$scenario.dsse.json" "$output/collector.pub.pem" | tee "$output/$scenario.result.json"
  jq -e --arg state "$expected" '.state == $state' "$output/$scenario.result.json" >/dev/null
  if [[ $expected == open ]]; then
    jq -e 'any(.reasons[]; contains("worker"))' "$output/$scenario.result.json" >/dev/null
  fi
}
capture partial open
ns set image deployment/worker "service=$fixed_image"
settle worker
capture verified verified
jq -e '.payload | @base64d | fromjson | .predicate.workloads[] | select(.name == "api") |
  .desired == 2 and ([.pods[].uid] | unique | length) == 2' "$output/verified.dsse.json" >/dev/null
(
  cd "$output"
  exec "$cli" watch --context "$context" --kubeconfig "$work/reader.kubeconfig" --policy policy.json \
    --key "$work/collector.key" --sboms sboms --dir watch --interval 2m
) >"$output/watch.jsonl" &
watch_pid=$!
await_watch() {
  local state=$1 deadline=$((SECONDS + 60)) bundle
  until bundle=$(jq -ser --arg s "$state" '[.[] | select(.state == $s)] | last | .bundle // empty' \
      "$output/watch.jsonl"); do
    if ! kill -0 "$watch_pid" 2>/dev/null || (( SECONDS >= deadline )); then
      echo "Watcher did not report $state" >&2; return 1
    fi
    sleep 1
  done
  verify "$output/$bundle" "$output/collector.pub.pem" | jq -e --arg s "$state" '.state == $s' >/dev/null
}
await_watch verified
ns rollout undo deployment/worker
settle worker
capture rollback open
await_watch open
stop_watch
jq -es 'any(.[]; .trigger == "event" and .state == "open")' "$output/watch.jsonl" >/dev/null
ns set image deployment/worker "service=$fixed_image"
settle worker
capture restored verified
ns delete rolebinding runtime-reader
deadline=$((SECONDS + 30))
while kubectl --context "$context" --kubeconfig "$work/reader.kubeconfig" --request-timeout=3s \
    -n remediation-demo get pods -o name >/dev/null 2>"$work/read-error"; do
  if (( SECONDS >= deadline )); then echo "Collector still has Pod list access after revocation" >&2; exit 1; fi
  sleep 1
done
if ! grep -Fq '(Forbidden)' "$work/read-error" ||
   ! grep -Fq 'User "system:serviceaccount:remediation-demo:collector" cannot list resource "pods"' "$work/read-error"; then
  echo "Expected the API server to deny the collector's Pod list request" >&2
  cat "$work/read-error" >&2
  exit 1
fi
capture visibility unknown
jq -e --slurpfile policy "$output/policy.json" '.reasons as $actual |
  [$policy[0].deployments[] as $name | ["cannot get Deployment", "cannot list ReplicaSets", "cannot list Pods"][] |
   "deployment/\($name): \(.) (Forbidden)"] - $actual |
  if length == 0 then true else error("Missing RBAC evidence: " + join(", ")) end' \
  "$output/visibility.result.json" >/dev/null

# An earlier bundle remains independently verifiable for its observation window.
verify "$output/verified.dsse.json" "$output/collector.pub.pem" | jq -e '.state == "verified"' >/dev/null
"$cli" keygen --private "$work/other.key" --public "$work/other.pub"
if verify "$output/verified.dsse.json" "$work/other.pub" >/dev/null 2>&1; then
  echo "Unexpected acceptance of an untrusted key" >&2; exit 1
fi
jq '.payload |= (@base64d | fromjson | .predicate.namespace="edited" | tojson | @base64)' \
  "$output/verified.dsse.json" >"$work/edited.dsse.json"
if verify "$work/edited.dsse.json" "$output/collector.pub.pem" >/dev/null 2>&1; then
  echo "Unexpected acceptance of altered observations" >&2; exit 1
fi
# Only authenticated, independently replayed observations enter the metrics.
"$cli" metrics --key "$output/collector.pub.pem" --policy "$output/policy.json" --sboms "$output/sboms" \
  "$output"/*.dsse.json "$output"/watch/*.dsse.json > "$output/metrics.json"
jq -e '.completedEpisodes == 2 and .regressions == 1 and .outstanding == false and
  .lastState == "unknown" and .meanTimeToVerifiedRemediationSeconds > 0' "$output/metrics.json" >/dev/null
echo "Verified partial=open, verified=verified, rollback=open, restored=verified, visibility=unknown."
echo "Offline evidence retained in $output"
