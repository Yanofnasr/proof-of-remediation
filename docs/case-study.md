# A Closed Ticket Is Not Proof of Remediation

The worker still ran an image containing react-server-dom-webpack 19.2.8. Two API replicas and a scheduler had already moved to 19.2.9, and a scanner could identify the fixed package in the new release. Closing the finding at that point would have left one affected replica in service.

React disclosed CVE-2026-126187 on October 14, 2026. GitHub published its reviewed database entry on November 10. React rates the flaw Critical and identifies 19.2.9 as the fix on the 19.2 branch. The question for this rollout was whether any replica still carried the affected package. [React advisory](https://github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3) · [GitHub Advisory Database](https://github.com/advisories/GHSA-xqc2-xf4c-x3h3)

The test verified two upstream npm archives against pinned SHA-512 values. Each single-platform OCI image contained the original files from one release. Syft scanned the finished images before deployment. The test recorded each image manifest digest alongside the SHA-256 of its CycloneDX document. The process running in each Pod only reads package metadata. Assessing whether real application code exposes the affected React behavior requires additional evidence.

## Following one worker

The collector read the four Pods through a Kubernetes identity with read-only permissions. Each container's status supplied an image digest. The verifier matched that digest to the reviewer's release evidence and checked the exact package URL and version.

| Evidence from the run | Decision |
| --- | --- |
| The worker's digest mapped to `pkg:npm/react-server-dom-webpack@19.2.8`. The other three replicas mapped to 19.2.9. | Open. The reason identified the affected worker Pod and container. |
| After updating the worker, all four replicas mapped to 19.2.9. Two successive inventories agreed. | Closed within the observation's freshness window. |
| A real Deployment rollback restored the worker's old digest under a new Pod UID. | Open again. The watcher recorded the change without being told which decision to expect. |
| The worker returned to 19.2.9 and fresh evidence covered all four replicas. | Verified again. The regression ended at this observation. |
| Workload read permissions were revoked. The collector could still identify the cluster. | Unknown. A signed observation recorded which inventory reads were forbidden. |

The watcher first verified the patched rollout. Its periodic interval was two minutes. The test allowed one minute for an event-triggered open decision and independently verified the resulting bundle. During a rollout, the watcher may see an unsettled Deployment before it can identify the affected image.

## What another engineer can verify

The saved bundle contains a signed in-toto statement describing the observed images and replicas. A reviewer supplies their own public key, policy and pinned SBOMs. They can verify the signature, recompute the finding and inspect the worker's identity after the cluster has been deleted. In the validation run, Cosign also accepted the closure statement for the fixed image. Changing its signed namespace caused verification to fail.

The old closure record still answers a historical question. No offline reviewer holding only that record can discover a subsequent rollback. The verifier therefore returns the observation interval and the deadline beyond which the evidence becomes too old. The cluster watcher supplies new observations as the rollout changes.

To reproduce the run and inspect the evidence, follow the [demo and offline verifier instructions](../README.md).
