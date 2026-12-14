# Proof of Remediation

Verify that a vulnerability fix reached every Kubernetes workload in scope. A read-only collector records the images that replicas actually run. An offline verifier authenticates that observation, checks the package inventory of each image and decides whether the finding can close.

The reference case is **CVE-2026-126187**, a Critical React Server Components advisory (CVSS 4.0 score 9.5). The demo tracks the published npm package `react-server-dom-webpack` across three Deployments and four replicas. On the 19.2 release line, React lists `19.2.8` as affected and `19.2.9` as patched. [React security advisory](https://github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3)

Both images contain the actual upstream package. The fixture verifies the registry tarballs against pinned SHA-512 values before packaging them, and Syft scans the resulting images. The workload reads package metadata. The finding measures whether an affected **package revision** is deployed. Application reachability requires a separate assessment.

| What changes | Expected result | Why |
| --- | --- | --- |
| The fixed image ships while one worker still runs version 19.2.8 | **Open** | The result names the Deployment, Pod, container and affected image digest |
| The worker moves to 19.2.9 | **Verified** | Fresh observations and pinned SBOMs account for all four replicas |
| Kubernetes rolls the worker back | **Open** | The running watcher sees the reintroduced image and publishes new signed evidence |
| The worker is patched again | **Verified** | A fresh collection establishes recovery from the regression |
| Workload read access is revoked | **Unknown** | The collector can establish cluster identity but cannot prove workload coverage |

Read the [original article](https://yanofnasr.medium.com/a-vulnerability-is-not-remediated-until-production-can-prove-it-7de3486ce880), the [case study from a live run](docs/case-study.md) or the [implementation and trust boundaries](docs/architecture.md).

## Run the demo

On Linux x86-64, use a running Docker engine, Bash 4+, GNU coreutils, Make, Python 3, curl, jq, tar and Go with automatic toolchain selection enabled. The race tests in `make check` also require cgo and a C compiler such as GCC. The first demo run installs checksum-pinned kind, kubectl and Syft binaries under `bin/tools`, downloads the Kubernetes node image and fetches two integrity-pinned npm tarballs. Other Linux architectures require compatible native tools on `PATH`. The Go toolchain and module versions are in [go.mod](go.mod).

```sh
make check
DEMO_OUTPUT="$PWD/demo-output" make demo
```

Choose a new output directory for each run. The demo creates and removes its own kind cluster, temporary kubeconfigs and private signing key. It uses a short-lived, read-only identity for collection. Saved evidence includes the public key, policy, upstream release pins, content-addressed SBOMs, five signed checkpoints, watcher observations and recomputed metrics. With `DEMO_OUTPUT` unset, the script prints the temporary evidence directory it created.

## Verify the closure independently

The following command works after the cluster has been deleted. For an independent review, obtain the trusted collector public key and the policy through your own trusted channel. The demo generates both locally.

```sh
bin/remediation verify \
  --key demo-output/collector.pub.pem \
  --policy demo-output/policy.json \
  --sboms demo-output/sboms \
  --bundle demo-output/verified.dsse.json
```

The JSON result contains the advisory, cluster, namespace, named Deployments, observation interval, freshness deadline, state and reasons. A fresh closure becomes `unknown` when its evidence expires. The signature remains independently checkable. Under the demo policy, freshness lasts 15 minutes from the start of collection.

To reconstruct the historical decision after expiry, replace `verify` with `replay`. The output labels the historical result as `decisionAtObservation` and includes `asOf`. Replay checks the original policy, evidence and rules at the signed end of collection. An older valid bundle cannot tell you whether a newer observation reversed the decision.

**Migration from v1.** The success state changed from `closed` to `verified`. Update automation and pass `--sboms` to `collect`. Older observation-only envelopes require `verify --legacy` or `replay --legacy` with their unversioned policy. These commands apply today's verifier to the old observation. V1 signatures do not bind the original policy or verdict.

To replay a CI run, download its `remediation-evidence` artifact from the successful workflow run, extract it into an empty `demo-output/` directory, and build the verifier from that run's commit with `make build`. Use the replay command above for each signed bundle. The bundled public key and policy reproduce the demo's trust choices.

A successfully evaluated `open`, `verified` or `unknown` decision exits zero. Invalid signatures, invalid inputs and operational failures exit nonzero. An automation that requires closure must check both command success and the state. This Bash pipeline enforces closure.

```bash
set -o pipefail
bin/remediation verify --key demo-output/collector.pub.pem \
  --policy demo-output/policy.json --sboms demo-output/sboms \
  --bundle demo-output/verified.dsse.json | jq -e '.state == "verified"'
```

## Measure remediation and regression

```sh
bin/remediation metrics --key demo-output/collector.pub.pem \
  --policy demo-output/policy.json --sboms demo-output/sboms \
  demo-output/*.dsse.json demo-output/watch/*.dsse.json
```

Each input must pass historical verification under one key and one versioned policy. The report counts completed episodes, outstanding work, regressions and time without sufficient evidence. Its mean covers completed episodes in the supplied history. Missing observations can bias it. See [metric definitions and limits](docs/architecture.md#metrics).

## Collect and reconcile

For another namespace, supply a read-only kubeconfig and a reviewer-approved policy. Start from `demo-output/policy.json`. Set `policyRevision` and `advisoryRevision` to stable identifiers for the approved inputs. Map image digests to CycloneDX SHA-256 digests under `artifacts`. Store each document in `sboms/<64-hex-digits>.json`. See [demo RBAC](demo/access.yaml) and [multi-platform OCI indexes](docs/architecture.md#multi-platform-oci-indexes) for the additional permissions needed by indexed images.

```sh
bin/remediation keygen --private collector.key --public collector.pub.pem

bin/remediation collect --kubeconfig reader.kubeconfig --context review \
  --policy policy.json --key collector.key --sboms sboms --out observation.dsse.json

bin/remediation watch --kubeconfig reader.kubeconfig --context review \
  --policy policy.json --key collector.key --sboms sboms \
  --dir observations --interval 30s
```

The watcher reconciles immediately, on Kubernetes watch notifications and after each quiet interval. It emits JSON lines with the trigger, previous state, decision and signed bundle path. A cluster identity failure emits `unknown` without a bundle. Stop with Ctrl+C. Set a retention policy for long-running deployments. Collection and key generation refuse to overwrite existing files.

## Evidence model

- **Runtime identity.** The collector follows Deployment, ReplicaSet and Pod owner UIDs, compares two inventories, and reads each regular container's actual status image ID. It retains affected images seen in either pass.
- **Package identity.** The reviewer supplies the cluster, workload scope, exact package versions, maximum observation age and a map from runtime image digests to SBOM hashes. The npm package URL, CycloneDX component metadata and version must agree. Each matching component must also identify its installed directory or manifest through a [CycloneDX occurrence or Syft path](docs/architecture.md#package-installation-evidence). Lockfile-only evidence leaves the version unconfirmed.
- **Verification.** An in-toto v1 statement binds the observed image digests to a typed predicate. A DSSE envelope authenticates it with ECDSA P-256. An embedded Rego policy applies the decision precedence after the evidence checks. CI also verifies the closure signature, predicate type and a fixed-image subject with Cosign.
- **Coverage.** A known affected replica keeps the finding open despite gaps elsewhere. Missing inventory, unsupported init or ephemeral containers, an unsettled rollout, a scaled-to-zero workload or an unrecognized package version can prevent closure.

The security claim concerns image packages associated with API-reported running containers. Mounted volumes, writable container layers and application memory are outside the measurement. Read the [architecture and trust model](docs/architecture.md) for the decision contract, diagram and acceptance plan.

## Security and releases

Use [private reporting](SECURITY.md) for security issues. The [threat model](THREAT-MODEL.md) describes the trust assumptions and limits of signed evidence. The [release procedure](docs/release.md) explains how to verify the binaries, SBOMs and evidence archive against a reviewed source commit.
