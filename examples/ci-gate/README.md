# CI/CD Pull Request Merge Gate Example

This directory shows how to use Action Firewall with [`blueprints/ci-merge-gate.yaml`](../../blueprints/ci-merge-gate.yaml) to govern automated or coding-agent-assisted PR merges.

## Platform Integrations

| Platform | Template / Guide | Offline Mode (`eval --ci-exit-code`) | Online Mode (`POST /v1/actions/submit`) | Best Fit |
| --- | --- | --- | --- | --- |
| **GitHub Actions** | [`github-actions-pr-gate.yml`](github-actions-pr-gate.yml) | Yes | Yes | Public & Enterprise GitHub repositories |
| **GitLab CI (Self-Hosted & GitLab.com)** | [`gitlab-ci-pr-gate.yml`](gitlab-ci-pr-gate.yml) | Yes (`GIT_DEPTH: "0"`, protected target-branch policy fetch) | Yes (private VPC + Commit Status / Retry unblock) | Private GitLab instances & GitLab.com |
| **Alibaba Cloud Yunxiao Flow (云效)** | [`yunxiao-flow-guide.md`](yunxiao-flow-guide.md) | Yes (separate read-only policy Code Source + ACR image) | Yes (VPC-internal serve + DingTalk / Feishu alerts) | Alibaba Cloud Codeup / Yunxiao pipelines |

## Files

- `action-definition.yaml` — Tool schema (`merge_pull_request@1`) binding `base_branch` and `head_sha` into the deterministic `ActionHash` and declaring trusted facts (`ci_passed`, `security_scan_passed`, `touches_sensitive_path`, `ai_authored`, `changed_lines`, `recent_merges_1h`).
- `pr-cases.jsonl` — 7 offline evaluation and replay fixtures covering `allow`, `deny`, `approve` (with `disallow_self_approval: true`), and `quarantine`.
- `github-actions-pr-gate.yml` — Reference GitHub Actions workflow demonstrating both offline and online modes.
- `gitlab-ci-pr-gate.yml` — Reference GitLab CI template for self-hosted GitLab and GitLab.com (internal registry image, anti-shallow-clone `GIT_DEPTH: "0"`, target-branch policy extraction, strict exit-code and `jq` checks).
- `yunxiao-flow-guide.md` — Step-by-step Alibaba Cloud Yunxiao Flow integration guide (ACR image packaging, read-only policy source isolation, copy-paste offline/online scripts, DingTalk/Feishu alerts).

## Mode A: Offline Evaluation with `--ci-exit-code`

Use `action-firewall eval --ci-exit-code` directly in CI pipelines to evaluate trusted runner-collected PR facts and fail/branch deterministically on exit code while still writing complete JSON to stdout:

```sh
set +e
action-firewall eval \
  -definition examples/ci-gate/action-definition.yaml \
  -policy blueprints/ci-merge-gate.yaml \
  -input examples/ci-gate/pr-cases.jsonl \
  -case small-green-pr-allow \
  --ci-exit-code > decision.json
code=$?
set -e
cat decision.json
```

> **Important CI wiring notes:**
> - **Never pipe `eval` into `tee` without `pipefail`**: piping masks non-zero exit codes in default `sh`/`bash`. Redirect to `decision.json`, capture `$?`, then inspect `decision.json`.
> - **Demo fixture vs. production PR gate**: `pr-cases.jsonl` is a sample fixture. In real pull-request checks, load `-policy` and `-definition` from a trusted base branch/artifact (never from untrusted PR edits) and feed a runner-generated JSONL record built from authoritative GitHub/GitLab API checks for the current PR.

### Deterministic CI Exit Codes (`--ci-exit-code`)

When evaluating one or more fixtures, `--ci-exit-code` exits according to the **highest-risk decision** (`deny > quarantine > approve > allow`):

| Exit Code | Meaning |
| --- | --- |
| `0` | All evaluated cases returned `allow` |
| `10` | Highest-risk decision is `approve` (human review required) |
| `11` | Highest-risk decision is `quarantine` (anomalous velocity / manual triage) |
| `12` | Highest-risk decision is `deny` (hard policy violation) |
| `20` | Input error, policy compilation error, or runtime failure |

Without `--ci-exit-code`, `action-firewall eval` preserves its legacy behavior (exits `0` on valid evaluation regardless of decision).

## Mode B: Online Action Firewall (`POST /v1/actions/submit`)

For live staging, non-self teammate approvals (`disallow_self_approval: true`), MySQL idempotency, and audit trails, submit actions to a running `action-firewall serve` instance:

- **Trust boundary**: `/v1/actions/submit` accepts **only** `untrusted_action` (`tool`, `target`, `arguments`). It rejects client-supplied `trusted_context` and never accepts client-supplied `facts`.
- **Never gate on HTTP 2xx alone**: `/v1/actions/submit` returns HTTP `200` for `REJECTED`, `QUARANTINED`, and `shadow_mode: true`, and HTTP `202` for `PENDING_APPROVAL`. Always validate the response body with `jq -e '.status == "SUCCEEDED" and .executed == true and (.shadow_mode != true)'` and fail the CI step otherwise. After required human approvals complete, re-verify the committed `head_sha` and intent status before merging.
- Configure a server-side Fact Provider (backed by the GitHub/GitLab API) to supply authoritative `ci_passed`, `security_scan_passed`, `touches_sensitive_path`, `ai_authored`, `changed_lines`, and `recent_merges_1h` values.
- Configure `ACTION_FIREWALL_NOTIFY_CHANNELS` with `team-ci-alerts` to post redacted decision alerts and console approval deep links to Slack/Feishu/DingTalk/WeCom/Webhook.
