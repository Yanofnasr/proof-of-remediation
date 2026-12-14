# Security policy

## Report a security issue

[Submit a private report on GitHub](https://github.com/Yanofnasr/proof-of-remediation/security/advisories/new). Sign in and select **Report a vulnerability** under the repository's **Security** tab if the direct link redirects you. Keep details out of public issues, discussions and pull requests while the report is under review.

Please include the affected commit or release, the command or workflow involved, what you expected, what happened and the security impact. For a verdict problem, a small synthetic policy and observation with the expected and actual states are useful. Use a disposable environment you control.

Remove credentials, kubeconfigs, private keys, internal identifiers and production inventories from attachments. Editing a signed observation invalidates its signature. Recreate the example with synthetic data and a disposable key pair, and share only the public key for verification.

## Supported versions

Security fixes target `main`. There is currently no maintained release branch. Include the exact revision in reports, especially when using `--legacy` with older observations.

## Intentional demo dependency

The [demo release mapping](demo/npm-releases.json) deliberately pins `react-server-dom-webpack` 19.2.8 and 19.2.9 to demonstrate the affected and fixed revisions for [CVE-2026-126187](https://github.com/react/react/security/advisories/GHSA-xqc2-xf4c-x3h3). The [Go fixture](demo/fixture/main.go) reads package metadata without executing React. Run the demonstration only in the disposable kind cluster and keep its images out of production.

The affected package in the demo image is expected. Please report any unintended inclusion in the distributed verifier or exposure outside the demo. See the [threat model](THREAT-MODEL.md) for what a verified decision establishes.
