# Proof of Remediation threat model
<!-- threat-model-format: 1 -->

## System

The Go CLI collects and signs Kubernetes observations for a declared set of Deployments. An offline reviewer checks whether every expected running replica has evidence of a fixed package version. A separate [demo](demo/run.sh) creates disposable infrastructure and example evidence. The demo's administrative access is unnecessary for normal collection.

## Principals

- P1 Public contributors and download mirrors can supply code, archives and build outputs. They have no authority to approve releases.
- P2 Evidence distributors can supply, delay or omit bundles and documents. The reviewer chooses trust inputs independently.
- P3 Workload operators can change deployments and images. The collector relies on the Kubernetes API and nodes to report identity, ownership and status accurately.
- P4 The release evidence supplier is trusted to inventory the correct image and platform. The collector is trusted to report observations honestly and protect its signing key.
- P5 Reviewers select trusted builds, keys, clocks, policy revisions, scope and artifact bindings. Maintainers control which changes and releases to approve.

## Assets

- A1 The integrity of current decisions and historical measurements.
- A2 Collector credentials, signing keys and operational inventory. Signed bundles expose workload names, cluster identifiers and artifact mappings to their readers.
- A3 Source history, build integrity and authority to publish trusted releases.

## Wanted

- W1 False verification of an affected, stale or incompletely observed workload (S1, S2).
- W2 Acceptance of substituted evidence, mixed policies or altered decisions (S2).
- W3 Disclosure of credentials or unintended access to the collector host or cluster (S1, S2, S3).
- W4 Unreviewed code or artifacts acquiring release authority (S3).

## Not wanted

No blanket exclusions. See [the security policy](SECURITY.md#intentional-demo-dependency) for the expected demo contents.

## Validation

- V1 Identify the principal, input, affected asset and expected outcome. Use synthetic evidence and disposable keys.
- V2 Run `make check` for regression tests. Use `make demo` on an isolated Docker host for the rollout, rollback and permission-loss scenarios.

## Surfaces

### S1 Cluster access and observation

- paths: `internal/cluster/**`, `cmd/remediation/watch.go`, `demo/access.yaml`
- reached by: P3, P4, P5
- input: Trusted kubeconfig, explicit context, workload scope and Kubernetes objects.
- invariants:
  - I1 `Collect` in `internal/cluster/collect.go` checks the cluster UID and compares two inventories. Changes prevent verification while preserving observed affected images.
  - I2 `Changes` in `internal/cluster/events.go` supplies reconciliation hints. The watcher collects fresh evidence and retains a periodic fallback.
- sinks: Signed snapshots and watcher events.

Use a dedicated read-only identity. The [demo RBAC](demo/access.yaml) permits reading the `kube-system` namespace for identity, named Deployments and namespace-wide Pod and ReplicaSet lists and watches. Grant Node `get` only for indexed images, restricted to relevant names where practical. Protect the kubeconfig and restrict access to stored observations.

### S2 Evidence and decisions

- paths: `cmd/remediation/**`, `internal/attest/**`, `internal/proof/**`
- reached by: P2, P4, P5
- input: Signed observations, reviewer key and policy, local SBOMs and optional OCI indexes.
- invariants:
  - I3 `Verify` in `internal/attest/attest.go` checks the signature, predicate type and subjects. `checkBundle` in `cmd/remediation/evidence.go` checks v2 policy and rules and independently evaluates the observation.
  - I4 `Evaluate` in `internal/proof/evaluate.go` checks eligibility before reading documents. `checkPackage` in `internal/proof/bom.go` requires pinned bytes and component-specific installation evidence.
  - I5 `Summarize` in `internal/proof/metrics.go` rejects mixed scopes and policy revisions. Unknown intervals cannot close an open episode.
- sinks: Evidence files, current and historical decisions, and aggregate metrics.

`keygen` writes an unencrypted private key with owner-only permissions. Keep it outside source control and evidence archives. Distribute the public key and approved policy through an independent channel. On compromise, stop trusting the key, rotate it, update reviewers and recollect evidence. Revocation and trust distribution are operator responsibilities.

### S3 Builds, demo and release

- paths: `.github/**`, `scripts/**`, `demo/**`, `Makefile`, `go.mod`, `go.sum`
- reached by: P1, P4, P5
- input: Pull requests, modules, tools, images and npm archives.
- invariants:
  - I6 `scripts/install-tools.sh` checks pinned Linux AMD64 downloads. `package_files` in `demo/fixture/image.py` checks the release hash before reading the archive.
  - I7 `demo/run.sh` uses temporary cluster credentials and a separate signing key. The demo generates its own trust inputs.
- sinks: Build outputs, CI evidence and published assets.

Run public pull requests on disposable runners without release authority, deployment credentials or production signing keys. Build releases from reviewed source in a separate trusted context. Verify release provenance independently. A public key shipped with demo evidence reproduces the example but cannot establish who published the verifier.

## Global invariants

- G1 A closure gate requires a successful `verify` command and `state == "verified"`. The [decision rules](internal/proof/decision.rego) preserve confirmed affected replicas over gaps in otherwise eligible observations.
- G2 Historical replay and metrics describe only supplied observations. A valid signature cannot establish that the latest record was supplied or that no rollback occurred between samples. Claims of complete history require an independent checkpoint and continuity checks, as shown in the [case study](docs/case-study.md).

The [measurement limits](docs/architecture.md#measurement-limits) exclude mutable runtime files and application exploitability. A compromised collector, node, scanner or signing key can invalidate the underlying assumptions.
