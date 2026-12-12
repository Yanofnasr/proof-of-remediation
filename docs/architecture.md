# A decision a reviewer can reproduce

A fixed image in a registry proves that a release exists. Closing a finding requires evidence about the replicas that actually run. This implementation follows one exact-version advisory across a reviewer-declared set of Kubernetes Deployments. The collector signs observations. The verifier derives a decision from those observations, the reviewer's policy, the reviewer's clock and digest-pinned CycloneDX documents.

```mermaid
flowchart LR
    K[Kubernetes API] -->|Deployment, ReplicaSet, Pod status| C[Collector]
    SK[Collector private key] --> C
    C -->|Signed observation and evidence manifest| E[DSSE envelope]
    N[Integrity-pinned npm release] --> I[Single-platform OCI image]
    I -->|Scan exact artifact| B[CycloneDX document]
    P[Reviewer policy] --> C
    P -->|Scope, versions, image to SBOM pins| V[Offline verifier]
    B --> C
    J[Optional OCI index] --> C
    J --> V
    PK[Trusted collector public key] --> V
    E --> V
    B --> V
    T[Verification time] --> V
    V --> R{Decision}
    R --> O[Open with affected replica]
    R --> X[Verified across declared scope]
    R --> U[Unknown with evidence gaps]
```

## Decision contract

| Observation | Result |
| --- | --- |
| A fresh, in-scope container runs an image with positive evidence of the affected component version | Open, including when a different replica is missing |
| Every declared workload and expected regular container is covered by fresh, stable observations and positive fixed-version evidence | Verified |
| Scope or coverage cannot establish closure, the snapshot has expired, or an image has no trusted package evidence | Unknown |
| Invalid signature, incompatible policy or rules, changed evidence or a decision that fails replay | Verification error |

The policy identifies the cluster by the UID of its `kube-system` namespace. Workload names refer to Deployments inside one namespace. Kubernetes owner UIDs link Deployments, ReplicaSets and Pods. Each observed regular container contributes its own runtime image ID. Desired image tags cannot establish runtime identity. A scaled-to-zero Deployment provides no running replica on which to establish closure.

The artifact map is a reviewer trust input. Each entry binds a runtime image digest to the SHA-256 of exact SBOM bytes. The demo obtains those associations while building and scanning each image, independently of cluster reads. A Kubernetes runtime may expose a manifest digest or a configuration digest. Only identities explicitly catalogued from the artifact can contribute package evidence. The demo uses single-platform images. Operators must provision equivalent trusted bindings for their runtime and platform.

## Multi-platform OCI indexes

When the observed ID is an index, list its SHA-256 digest in the policy's `indexes` array. Put the exact OCI index bytes in `sboms/<index-hex>.json`. Map each child manifest digest to its own SBOM pin in `artifacts`. A digest cannot appear in both places. If the runtime already supplies a platform manifest digest, use its direct binding.

Only indexed observations require Kubernetes `get` on the assigned Nodes. Restrict that cluster-scoped permission with `resourceNames` where practical. The single-platform demo grants no Node permissions. Both passes check Node identity and derive the native platform from Node status. The collector signs the platform alongside the observed index ID.

The verifier checks the index hash before selecting one unqualified Linux AMD64 or ARM64 image manifest. It never follows registry URLs. The supported profile requires an explicit OCI schema 2 index and image descriptors, valid digests and positive sizes. Missing Node access, ambiguous matches, unsupported variants and nested indexes leave a gap. This assumes native platform selection. For emulation or runtime overrides, require independently established child image identity. The reviewer supplies the child-to-SBOM bindings. The verifier does not fetch or rebuild image layers.

## Trust boundaries and time

The reviewer chooses the public key and policy independently of the bundle. The collector is trusted to report the API honestly. The release evidence supplier is trusted to scan the correct artifact and inventory the component accurately. A valid signature authenticates the collector's claim. It cannot establish that the node, API, collector, scanner or signing key was uncompromised.

The v2 DSSE envelope signs an in-toto v1 statement. Its subjects are the observed runtime image digests. The predicate contains the workload snapshot and a manifest with the following fields.

| Field | What the verifier checks |
| --- | --- |
| `policy` | Full typed policy including both revisions, scope, freshness, artifact pins and indexes. Its digest is SHA-256 over Go JSON serialization of the typed structure. Map order and JSON whitespace are immaterial. List order matters. |
| `rulesDigest` | SHA-256 of the embedded Rego source. Archive the verifier build as well, since the Go evidence checks also affect the outcome. |
| `documents` | Each requested document's expected digest and actual SHA-256, or `missing`. External files are read only as needed for eligible observations. |
| `decision` | Independently recomputed state, policy digest, revisions, observation interval, expiry and reasons. |

Use distinct revision identifiers when the approved policy or advisory assessment changes. The demo hashes the reviewed release mapping in `npm-releases.json` for `advisoryRevision`. It covers the chosen package and versions, without tracking future upstream edits. Changes to documents after signing invalidate reproduction. A gap already present at collection remains reproducible with the same missing inputs. Standalone result JSON, event logs and metrics are derived views. Verify the signed observations to reconstruct them.

Discovery spans multiple API reads. Two inventory passes detect changes visible between reads. They cannot provide an atomic transaction across Kubernetes resource types or prove the current state of a disconnected node. Freshness starts at the beginning of collection. Successful offline verification describes the observation interval. A rollback becomes visible to a reviewer through a newly collected bundle. An old bundle can still be authenticated after it ceases to support a current closure. The separate replay command reconstructs the decision at the signed observation time and labels the result as historical.

The policy identifies one library by a canonical, unscoped npm package URL and two explicit versions. The reference case uses the 19.2.8 and 19.2.9 releases of react-server-dom-webpack for CVE-2026-126187. Other release lines and additional versions remain unknown under this policy.

### Event-driven reconciliation

After confirming cluster identity, the watcher opens Pod and ReplicaSet streams in the namespace and one name-filtered stream per Deployment. It lists to obtain a resource version and relists after errors or disconnects. The demo limits Deployment reads to three names. Large scopes should account for the per-Deployment streams and namespace-wide event volume.

Subscription, change and disconnect notifications queue at most one pending reconciliation. Each run repeats both inventory passes. The event payload never establishes a verdict. The periodic timer bounds the wait after each run even when watches are denied. A failed cluster identity check produces an unsigned diagnostic, so the signed history alone cannot measure that outage. Restart with the new policy when a revision changes.

### Metrics

`metrics` authenticates and replays each supplied v2 bundle. It sorts by observation end, collapses duplicate decisions and rejects conflicting decisions at the same time. One report covers one policy digest. No interval extends past the last observation.

- An episode starts at the first `open` and ends at the next `verified`. An intervening `unknown` keeps the clock running. The first duration and mean are null until at least one episode completes.
- A new episode after a verification is a regression. Regression seconds include unresolved time through the end of the window. An outstanding episode is reported separately from the mean.
- Unknown seconds include explicit uncertainty and time past the last verdict's expiry until the next observation. This interval can overlap a regression.

These are elapsed observation times. Sampling gaps and omitted bundles can conceal activity. Signatures protect individual records, while history completeness requires an independently maintained sequence or log.

### Package installation evidence

The verifier checks the root component and nested inventory in CycloneDX JSON 1.4 through 1.6. Library type, component name, group, version and versioned PURL must agree. Every matching entry needs its own installation path, whether its scope is required, optional, excluded or omitted. A parent or sibling cannot supply that path.

| Source on the matching component | Accepted versions |
| --- | --- |
| `evidence.occurrences[].location` | CycloneDX 1.5 and 1.6 |
| Syft property named `syft:location:<index>:path` with a numeric index | CycloneDX 1.4 through 1.6 |

At least one path must identify the package's own `node_modules/<name>` directory or its direct `package.json`. For example, Syft reports `/app/node_modules/react-server-dom-webpack/package.json` in the demo. A lockfile alone, an example manifest or a missing path leaves the version unconfirmed. This prevents closure even when a different entry establishes a fixed version. An independently confirmed affected copy still takes precedence and keeps the finding open.

### Measurement limits

Mounted volumes, runtime file writes and code loaded into memory fall outside the image inventory. Application-level exploitability depends on how the framework uses the package. Additional version ranges, package ecosystems and workload controller kinds require their own evidence rules.

## Implementation and acceptance plan

| Increment | Acceptance evidence |
| --- | --- |
| Define the scope and trust contract | Review the decision table, time model and declared omissions |
| Evaluate replica and package observations | Test incomplete, mixed, duplicate, stale and future observations plus SBOM integrity |
| Sign evidence and verify it offline | Test signature changes, key substitution and authenticated subject agreement |
| Discover actual running replicas | Test ownership, incomplete status, rollouts and failed inventory reads |
| Expose collection, independent verification and periodic reconciliation | Exercise CLI inputs, key handling, file creation and error exits |
| Reproduce the lifecycle in kind | Observe open, verified, reopened and unknown using live changes and recheck a saved closure offline |
| Automate verification | Run formatting, vet, race tests and the cluster scenario from a clean checkout |

## Specifications

- Kubernetes Deployment ownership and reconciliation. [Kubernetes Deployments](https://kubernetes.io/docs/concepts/workloads/controllers/deployment/)
- Watch continuity and expired versions. [Kubernetes API concepts](https://kubernetes.io/docs/reference/using-api/api-concepts/#efficient-detection-of-changes)
- Platform descriptors. [OCI image index](https://github.com/opencontainers/image-spec/blob/main/image-index.md)
- Content-addressed image descriptors. [OCI image specification](https://github.com/opencontainers/image-spec/blob/main/descriptor.md)
- Component inventory format. [CycloneDX specification](https://cyclonedx.org/specification/overview/)
- Digest-bound statement subjects. [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
- Signature envelope and pre-authentication encoding. [DSSE protocol](https://github.com/secure-systems-lab/dsse/blob/master/protocol.md)
