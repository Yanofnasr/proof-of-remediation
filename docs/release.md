# Release procedure

## Repository controls

Keep pushes to `main` protected by signed commits, pull requests, resolved discussions, linear history, and deletion and force-push restrictions. After the first pull request has run, select **CI checks** and **Dependency review** as required checks from GitHub Actions. Keep the up-to-date branch requirement enabled. Requiring an independent approval needs a second trusted maintainer.

Use GitHub-hosted runners and read-only workflow defaults. Require full commit SHA pins for actions and approval for all external contributors. Keep repository and environment secrets out of public PR jobs. Enable the dependency graph, Dependabot alerts and security updates, secret scanning with push protection, and CodeQL default setup for the supported languages. Confirm successful runs in the Security tab. Enable immutable releases before the first publication and restrict the creation and modification of version tags to release maintainers.

| Trigger | Work | Authority |
| --- | --- | --- |
| Pull request to `main` | Tests, static checks, module integrity and dependency review | Read-only. No release credentials or evidence uploads. |
| Push to `main` | Disposable cluster, signed demo, Cosign verification and evidence upload | Read-only repository access. The demo creates ephemeral keys. |
| Manual **Prepare release** on protected `main` | Repeat verification, build both binaries, generate SBOMs and replay the evidence | A separate job attests the files. No job creates a tag or publishes a release. |

## Prepare and verify a candidate

1. Select the reviewed commit on `main`. Confirm its signature and successful verification run. Run **Prepare release** on `main` and check that the run used that exact commit.
2. Download `release-candidate` from the successful run within 14 days. Extract it into an empty directory. Use an independently obtained commit SHA and the GitHub CLI to check each file before executing anything.

```bash
set -euo pipefail
repo=Yanofnasr/proof-of-remediation
: "${SOURCE_SHA:?Set SOURCE_SHA to the reviewed 40-character commit SHA}"
for file in SHA256SUMS remediation-linux-{amd64,arm64}{,.cdx.json} remediation-evidence.zip; do
  gh attestation verify "$file" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/heads/main --source-digest "$SOURCE_SHA" \
    --deny-self-hosted-runners
done
sha256sum --check SHA256SUMS
```

3. Inspect the SBOMs. Extract the evidence ZIP separately and reproduce the [signed metrics](../README.md#measure-remediation-and-regression). The demo public key authenticates observations within that run. GitHub's attestation binds the candidate files to the build workflow.
4. Sign an annotated version tag on the reviewed commit and verify it locally. Push the exact tag, create a draft release using that tag, attach the six verified files and review the release notes before publication. Verify the published downloads again. For a correction, issue a new version.

GitHub Actions ZIP downloads may lose executable permissions. Restore the executable bit only on the verified binary for your platform. Never use a PR artifact as release input.

[Artifact attestation verification](https://docs.github.com/en/actions/how-tos/secure-your-work/use-artifact-attestations/use-artifact-attestations) · [Immutable releases](https://docs.github.com/en/code-security/concepts/supply-chain-security/immutable-releases)
