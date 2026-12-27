# Minimal local retrieval profile — candidate

This source-only Panopticon profile reuses the existing repository retrieval implementation and Context Packet v1 type contract. No npm install, pnpm, TypeScript compiler package, provider, infrastructure runtime, MCP, HTTP service, or vendor tooling is needed by the intended artifact. The full CLI and workspace are unchanged; their audit remains mandatory and separate. A green local-profile check never makes a failed or missing full workspace check pass.

## Qualification boundary

Use exactly Node 24.24.0 and Git in an already admitted isolated environment. The build uses Node's built-in stripTypeScriptTypes API on the exact reviewed source blob, checks the emitted import list, copies the profile CLI and emits a deterministic file-hash manifest and artifact-only CycloneDX inventory. This is not a full host/toolchain SBOM or a license grant. Node/Git distribution provenance, security advisories, platform applicability and license terms, upstream permission and any third-party material remain subject to review. No external distribution is authorized. Requalify if the pinned retrieval or domain-contract blob changes.

The synthetic check builds twice, compares every artifact byte, compares index, answer and eval with the shared implementation and exercises negative fixtures. It does not claim independent full CLI runtime parity or native qualification. No package install is performed; no third-party package advisory lookup is applicable to the intended empty npm graph. This does not certify Node/Git or bundled Node internals as vulnerability-free.

## Proposed local interface (not authorization to run)

From an exact reviewed detached source checkout, under the existing continuous source/input integrity boundary:

    node profiles/local-retrieval/build.mjs /approved/new-artifact-directory
    node /approved/new-artifact-directory/cli.mjs index-repo --stdin --expected-revision EXACT_GIT_COMMIT
    node /approved/new-artifact-directory/cli.mjs answer-repo --stdin --index-sha256 TRUSTED_INDEX_DIGEST
    node /approved/new-artifact-directory/cli.mjs eval-repo --stdin --index-sha256 TRUSTED_INDEX_DIGEST

Only the stdin JSON interface for the three retrieval commands is admitted in this profile. Existing request and answer schemas and packet fields are retained; index-repo adds indexSha256 to its success response, and omittedFiles with every declared file that the built-in exclusions or the private-address filter left out. The profile turns off core.fsmonitor for its own Git calls; other Git configuration stays an external gate. Errors are sanitized and return exit 1. No global installation. The existing full CLI interface is unchanged.

The source binding and digest must come from trusted operator custody; they are not authentication tokens or independently verified repository identity. Require a pre-screened exact file allowlist, commit-bound regular selected bytes, matching index/tree, no ignored/untracked shadow inputs, a fresh output in a real owner-only directory outside the source, verified index digest on reuse, and bounded packets. Unsupported path names fail closed. Stale/unknown results are still advisory and require canonical-source fallback. No guarantee that software pre/post checks prevent concurrent substitution: continuous read-only/no-writer protection, source identity and clean whole checkout, artifact integrity, approved Git configuration and executable path, sanitized environment, no credentials or network egress, corpus screening/parity and resource limits remain mandatory external gates. This is not a sandbox and does not approve any existing VM or runner. Actual READY_LOCAL and native pilot remain blocked until reviewed policy and separate authorization.

## Delivery lineage

WO-PF-14; WO-SYNDIMAC-PANO-INTEGRATION-001. Independent source base 307ce6337fd597d24127f87cf9bd89398f0b7a36. PR #8 remains open with its failed full audit and consumed repair attempt; no adoption of its unmerged commits. Review 7702422086 and Infra #2819 comment 7703014579 govern the proposed scope.
