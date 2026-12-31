# CI/CD Pull Request Merge Gate Example

This job checks a specific revision before a merge or deployment. **It does not merge code.**
Keep the required workflow, Python 3 helper, CLI, facts collector and [policy](../../blueprints/ci-merge-gate.yaml)
on a protected baseline. Never run a candidate's scripts with these credentials.
Use a repository-bound identity and require a fresh check for the current source head and target branch.
For a release, check the exact commit being promoted; protect the promotion step separately.

## Platform Integrations

| Platform | Template / Guide | Offline Mode (`eval --ci-exit-code`) | Online Mode (`POST /v1/actions/submit`) | Best Fit |
| --- | --- | --- | --- | --- |
| **GitHub Actions** | [`github-actions-pr-gate.yml`](github-actions-pr-gate.yml) | Yes | Yes | Public & Enterprise GitHub repositories |
| **GitLab CI (Self-Hosted & GitLab.com)** | [`gitlab-ci-pr-gate.yml`](gitlab-ci-pr-gate.yml) | Protected runner image | HTTPS gateway | Private GitLab instances & GitLab.com |
| **Alibaba Cloud Yunxiao Flow (云效)** | [`yunxiao-flow-guide.md`](yunxiao-flow-guide.md) | Yes (separate read-only policy Code Source + ACR image) | Yes (VPC-internal serve + DingTalk / Feishu alerts) | Alibaba Cloud Codeup / Yunxiao pipelines |

## Files

- `action-definition.yaml` — Tool schema (`merge_pull_request@1`) binding `base_branch` and `head_sha` into the deterministic `ActionHash` and declaring trusted facts (`ci_passed`, `security_scan_passed`, `touches_sensitive_path`, `ai_authored`, `changed_lines`, `recent_merges_1h`).
- `pr-cases.jsonl` — 7 offline evaluation and replay fixtures covering `allow`, `deny`, `approve` (with `disallow_self_approval: true`), and `quarantine`.
- `github-actions-pr-gate.yml` — Reference GitHub Actions workflow demonstrating both offline and online modes.
- `gate.py` — Shared check. Treat all nonzero exits as blocking. Online is required in the supplied YAML; add the independent offline job with `AF_OFFLINE_CHECK=enabled`. For an offline-only deployment require that job unconditionally and omit the online job.
- In GitLab use a protected, digest-pinned `ACTION_FIREWALL_TRUSTED_IMAGE`. In GitHub install a required workflow outside PR control and pin the checkout action to your reviewed revision. Forks without the protected credentials fail closed.

## Mode A: Offline Evaluation with `--ci-exit-code`

The runner supplies `TARGET_ID` (`pr_123` or `mr_123`), `BASE_BRANCH`, `HEAD_SHA` (full lowercase commit ID), and a read-only `PR_FACTS_JSONL` containing **one** event from its trusted collector with all six facts, counter and replay flag. Run `python3 -I examples/ci-gate/gate.py offline`. No fallback to a fixture. No business execution or outbound notification. To exercise the underlying CLI with **synthetic** input:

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
exit "$code"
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
- Set the same revision variables, `AF_URL` (trusted HTTPS origin; HTTP only for IP loopback tests) and `AF_CALLER_TOKEN` in protected settings. Run `python3 -I examples/ci-gate/gate.py online`. The helper requires HTTP 200, an action ID, `SUCCEEDED`, `executed:true`, `shadow_mode:false`, no audit warning and a matching downstream receipt. Pending, unknown, shadow, rejected, quarantined, invalid or unavailable all block. Inspect the original action after an uncertain response; never resubmit to resolve `UNKNOWN`.
- Configure a server-side Fact Provider (backed by the GitHub/GitLab API) to supply authoritative `ci_passed`, `security_scan_passed`, `touches_sensitive_path`, `ai_authored`, `changed_lines`, and `recent_merges_1h` values.
- Configure `ACTION_FIREWALL_NOTIFY_CHANNELS` with `team-ci-alerts` to post redacted decision alerts and console approval deep links to Slack/Feishu/DingTalk/WeCom/Webhook.
- The small green case requests a notification without human approval. Sending it is independent of the decision. A check executor must compare the live repository revision again before recording the status, returning this SDK result inside `execution_result`. A receipt for an earlier commit does not count. The repo integration, trusted collector and protected credentials are deployment inputs, not bundled Git hosting connectors.

```json
{"status":"SUCCEEDED","result":{"check_passed":true,"target_id":"pr_101","base_branch":"main","head_sha":"1111111111111111111111111111111111111111"}}
```
