# trustissues

Finds GitHub Actions OIDC trust that lets the wrong workflows into your AWS account.

GitHub Actions can swap a short-lived OIDC token for AWS credentials, so you don't need to store access keys as secrets. That's the right move, but the IAM role on the AWS side decides which workflows are allowed in, and the trust policy is easy to get wrong:

```json
"Condition": {
  "StringLike": { "token.actions.githubusercontent.com:sub": "repo:*" }
}
```

That role can be assumed by a workflow in **any** repository on GitHub, including one an attacker creates five minutes from now. Leave the `sub` condition out entirely and you get the same result. Slightly narrower mistakes (`repo:my-org/*`, `repo:my-org/app:*`) still hand your cloud credentials to repos and branches you never meant to trust.

trustissues reads IAM trust policies and GitHub workflow files, and reports these problems with a severity, an explanation and a fix.

## Install

```sh
go install github.com/zcolter/trustissues/cmd/trustissues@latest
```

Or download a binary from [releases](https://github.com/zcolter/trustissues/releases) for Linux, macOS or Windows (amd64/arm64). Each release ships checksums, SBOMs, a keyless cosign signature and SLSA build provenance. To verify one:

```sh
cosign verify-blob checksums.txt --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/zcolter/trustissues/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
sha256sum --ignore-missing -c checksums.txt

gh attestation verify trustissues_*_linux_amd64.tar.gz --repo zcolter/trustissues
```

## Usage

Audit every IAM role in an account. This needs only `iam:ListRoles` and `sts:GetCallerIdentity`:

```sh
trustissues aws --profile prod
```

Audit exported data instead, with no AWS access needed:

```sh
aws iam get-account-authorization-details > auth.json
trustissues aws --file auth.json
trustissues aws --file trust-policies/          # a directory of policy JSON files
```

Audit workflows in a local repo, or across a whole GitHub org (reads `GITHUB_TOKEN` or `GH_TOKEN`):

```sh
trustissues workflows .
trustissues github my-org
trustissues github my-org --repo api --repo infra
```

Example output:

```
CRITICAL PST002  arn:aws:iam::111122223333:role/gha-deploy
         Subject wildcard matches repositories in any organization
         "repo:*" does not pin the repository owner, so a workflow in an attacker's own repository can assume the role.
         fix: Pin the owner and repository in the sub claim, e.g. "repo:<org>/<repo>:...", or add an exact "repository_owner_id" condition.
```

### Flags

| Flag | Default | |
|---|---|---|
| `--format text\|json\|sarif` | `text` | SARIF works with GitHub code scanning |
| `--output FILE` | stdout | |
| `--min-severity LEVEL` | `low` | hide findings below this level |
| `--fail-on LEVEL\|none` | `high` | exit 1 when a finding is at or above this level |

Exit codes: `0` clean, `1` findings at or above `--fail-on`, `2` usage or input error.

## Rules

### IAM trust policies

| ID | Severity | What it catches |
|---|---|---|
| PST001 | critical | Trusts GitHub's OIDC provider with no repository restriction at all |
| PST002 | critical | `sub` wildcard that doesn't pin the owner (`*`, `repo:*`) |
| PST003 | high | `sub` wildcard across every repo in an org (`repo:my-org/*`) |
| PST004 | medium | Any branch, tag, environment or PR in a repo (`repo:my-org/app:*`) |
| PST005 | medium | Pull request workflows can assume the role |
| PST006 | medium | `aud` not checked, or checked with a wildcard |
| PST007 | low | Wildcard inside `StringEquals`, which is matched literally and probably breaks the role |
| PST008 | high | Only negative conditions (`StringNotLike`), so every other repo is allowed |
| PST009 | low | Any branch or tag (`ref:refs/heads/*`) instead of a protected environment |

trustissues accounts for exact `repository`, `repository_owner` and their `_id` claims. A broad `sub` pattern is fine when another condition pins the repo. It also handles `IfExists` and `ForAnyValue` operators, case-insensitive keys, and the GitHub Enterprise issuer path.

### Workflows

| ID | Severity | What it catches |
|---|---|---|
| PGW001 | high, or critical with `id-token: write` | `pull_request_target` checks out the PR's code |
| PGW002 | high | `id-token: write` in a workflow outside contributors can trigger (`pull_request_target`, `workflow_run`, `issue_comment`, `issues`) |
| PGW003 | low | `id-token: write` set for every job instead of the one that deploys |
| PGW004 | medium | Third-party action or reusable workflow not pinned to a commit SHA |
| PGW005 | low | No explicit `permissions` block |
| PGW006 | high | Untrusted input (PR title, branch name, comment body) interpolated into `run:` or `github-script` |

## In CI

```yaml
- run: go install github.com/zcolter/trustissues/cmd/trustissues@latest
- run: trustissues workflows . --format sarif --output trustissues.sarif --fail-on none
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: trustissues.sarif
```

Pin the action to a SHA in real use. trustissues will tell you if you don't.

## Limits

- It reads trust policies, not permission policies. A role that can be assumed but can't do anything is lower risk than this tool reports.
- Organization-level custom OIDC subject templates aren't detected, and subjects in formats other than `repo:` are mostly skipped.
- GCP Workload Identity and Azure federated credentials aren't covered yet.

## License

MIT
