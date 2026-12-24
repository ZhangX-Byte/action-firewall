# Alibaba Cloud Yunxiao Flow (阿里云云效流水线) Integration Guide

This guide explains how to integrate Action Firewall with **Alibaba Cloud Yunxiao Flow (云效 Flow)** and **Codeup** so engineering teams can replace blunt, static approval gates with deterministic CEL policy governance—without exposing internal services to the public internet.

---

## 1. Why Use Action Firewall in Yunxiao Flow?

Yunxiao Flow's built-in manual approval step (「人工卡点」) is static: either every pipeline run blocks waiting for a reviewer, or nobody is blocked at all. With coding agents and frequent small fixes, static gates quickly cause review fatigue or get turned off.

Action Firewall introduces **risk-based dynamic gating** driven by [`blueprints/ci-merge-gate.yaml`](../../blueprints/ci-merge-gate.yaml):

| Change Profile | Static Yunxiao Manual Gate | Action Firewall Policy Gate |
| --- | --- | --- |
| Small green change (CI & security passed, non-sensitive path) | Blocks every run or skips governance | **Auto `ALLOW`** + redacted alert to DingTalk / Feishu (`team-ci-alerts`) |
| Large AI-authored diff (`changed_lines > 300`) or sensitive path (`migrations/`, `auth/`) | Relies on human spotting it manually | **Blocks (`PENDING_APPROVAL`)** + requires **non-self `+1` approval** (`disallow_self_approval: true`) |
| Failing CI / security scan | May still be manually overridden | **Hard `DENY`** (cannot be overridden by approval) |
| High-frequency automated merge burst | Undetected | **`QUARANTINE`** for explicit triage |

---

## 2. Private Image & Intranet Deployment (Alibaba Cloud ACR)

Do not download GitHub release tarballs during Yunxiao pipeline runs—cross-border downloads are slow and brittle. Package the static Linux `action-firewall` binary once and push it to **Alibaba Cloud Container Registry (ACR)** inside the same region/VPC.

### Build and push a reusable runner image

```dockerfile
# Dockerfile.ci-runner
FROM alpine:3.21

RUN apk add --no-cache ca-certificates curl git jq

# Copy the pre-verified static Linux binary from the release archive:
# action-firewall_v1.0.0_linux_amd64.tar.gz (verify sha256sum against checksums.txt first)
COPY action-firewall /usr/local/bin/action-firewall
RUN chmod +x /usr/local/bin/action-firewall
```

```sh
ACR_REGISTRY="registry-vpc.cn-hangzhou.aliyuncs.com"
ACR_NAMESPACE="your-namespace"

docker build -f Dockerfile.ci-runner \
  -t "${ACR_REGISTRY}/${ACR_NAMESPACE}/action-firewall-ci:v1.0.0" .
docker push "${ACR_REGISTRY}/${ACR_NAMESPACE}/action-firewall-ci:v1.0.0"
```

In your Yunxiao Flow job configuration, select **自定义镜像 (Custom Image)** and point to your ACR image (`registry-vpc.<region>.aliyuncs.com/<your-namespace>/action-firewall-ci:v1.0.0`). All pipeline executions now run with **zero external internet dependency**.

---

## 3. Anti-Tampering Policy Boundary

A key advantage of Yunxiao Flow is that **pipeline orchestration and source repositories are cleanly decoupled**:

- **Offline mode (`eval --ci-exit-code`)**: Add a **separate, read-only Policy Repository** as an independent **代码源 (Code Source)** in Yunxiao Flow (for example, checked out at `../policy-repo` pinned to its protected `main` branch). Point `-policy` and `-definition` strictly to that read-only directory—never to the application MR repository being tested—so a merge request cannot weaken its own policy rules.
- **Online mode (`POST /v1/actions/submit`)**: Deploy `action-firewall serve` (backed by RDS MySQL 8.0+) inside your private VPC. Policy YAML lives on the server (or immutable ConfigMap/image), and Yunxiao Flow runners talk to it over a VPC-internal address using a **VPC 私有构建集群 (Private Build Cluster)** or VPC runner.

---

## 4. Copy-Paste Scripts for Yunxiao 「执行命令」 (Execute Command)

Add an **执行命令 (Execute Command)** step using the ACR runner image from Section 2.

### Option A: Offline Deterministic Gate (`eval --ci-exit-code`, Zero Server)

> **Exit-code warning**: Never pipe `action-firewall eval` into `tee` without `pipefail`. Redirect stdout to `decision.json`, capture `$?`, print `decision.json`, and fail explicitly on any non-zero exit code.

```sh
#!/bin/sh
set -eu

# 1. Policy & action definition MUST come from a separate read-only Code Source
#    (e.g. Yunxiao multi-source checkout mounted at POLICY_DIR), never from untrusted MR code.
POLICY_DIR="${POLICY_DIR:-../policy-repo}"
POLICY_FILE="${POLICY_DIR}/blueprints/ci-merge-gate.yaml"
DEFINITION_FILE="${POLICY_DIR}/examples/ci-gate/action-definition.yaml"

# 2. DEMO FIXTURE vs. PRODUCTION FACT INPUT:
#    Replace INPUT_JSONL / CASE_NAME with a runner-generated single-line JSONL built
#    from Codeup MR metadata, CI/security scan outputs, and `git diff --numstat`.
INPUT_JSONL="${PR_FACTS_JSONL:-${POLICY_DIR}/examples/ci-gate/pr-cases.jsonl}"
CASE_NAME="${PR_CASE:-small-green-pr-allow}"

# 3. Run offline evaluation without piping through `tee` so exit codes are preserved.
set +e
action-firewall eval \
  -definition "${DEFINITION_FILE}" \
  -policy "${POLICY_FILE}" \
  -input "${INPUT_JSONL}" \
  -case "${CASE_NAME}" \
  --ci-exit-code > decision.json
code=$?
set -e
cat decision.json

case "${code}" in
  0)
    echo "ALLOW: Change passed all Action Firewall merge gates."
    ;;
  10)
    echo "BLOCKED (APPROVE REQUIRED): Teammate (+1) approval required (no self-approval)." >&2
    exit 10
    ;;
  11)
    echo "BLOCKED (QUARANTINE): High-velocity merge anomaly; manual triage required." >&2
    exit 11
    ;;
  12)
    echo "BLOCKED (DENY): Required CI or security checks failed." >&2
    exit 12
    ;;
  20)
    echo "BLOCKED (ERROR): Invalid policy, definition, or input JSONL." >&2
    exit 20
    ;;
  *)
    echo "BLOCKED (UNEXPECTED EXIT CODE): ${code}" >&2
    exit 1
    ;;
esac
```

### Option B: Online VPC-Internal Gate (`POST /v1/actions/submit`)

Configure the following encrypted variables in Yunxiao Flow (**环境变量 / 私密变量**):

- `ACTION_FIREWALL_URL` — VPC-internal endpoint (e.g., `http://action-firewall.vpc.internal:8080`, never exposed publicly)
- `ACTION_FIREWALL_CALLER_TOKEN` — encrypted Bearer token mapped server-side to the caller's `tenant_id` and `actor`
- `TARGET_MR_ID` — Codeup merge request ID (e.g., from Yunxiao built-in trigger variables)
- `TARGET_BASE_BRANCH` — protected target branch (e.g., `main`)
- `TARGET_HEAD_SHA` — exact commit SHA being gated (e.g., `${CI_COMMIT_ID}`)

On the `action-firewall serve` side, configure:
- A trusted VPC-internal **Fact Provider** querying Codeup / Yunxiao OpenAPI for authoritative `ci_passed`, `security_scan_passed`, `changed_lines`, `touches_sensitive_path`, and `recent_merges_1h`.
- `ACTION_FIREWALL_NOTIFY_CHANNELS` with `team-ci-alerts` pointing to your **DingTalk (钉钉)**, **Feishu (飞书)**, or **WeCom (企业微信)** group bot so decisions and console review links land directly in team chat (plaintext approval tokens are never sent to group chat).

```sh
#!/bin/sh
set -eu

# TRUST BOUNDARY:
# Submit ONLY `untrusted_action`. Do NOT include `facts` or `trusted_context`.
# Binding both `target.id` and `arguments.head_sha` prevents post-approval push bypass.
payload=$(jq -n \
  --arg target_id "mr_${TARGET_MR_ID}" \
  --arg base_branch "${TARGET_BASE_BRANCH}" \
  --arg head_sha "${TARGET_HEAD_SHA}" \
  --arg summary "Merge MR #${TARGET_MR_ID} into ${TARGET_BASE_BRANCH}" \
  '{
    tool: {name: "merge_pull_request", version: "1"},
    target: {type: "pull_request", id: $target_id},
    arguments: {
      base_branch: $base_branch,
      head_sha: $head_sha
    },
    intent_summary: $summary
  }')

# HTTP 2xx alone is NOT enough: REJECTED / QUARANTINED / shadow_mode=true return 200
# and PENDING_APPROVAL returns 202. Always verify the structured business terminal state.
http_code=$(curl -sS -o response.json -w '%{http_code}' \
  -X POST "${ACTION_FIREWALL_URL%/}/v1/actions/submit" \
  -H "Authorization: Bearer ${ACTION_FIREWALL_CALLER_TOKEN}" \
  -H "Content-Type: application/json" \
  -d "${payload}")
cat response.json
echo ""

if [ "${http_code}" -lt 200 ] || [ "${http_code}" -ge 300 ]; then
  echo "BLOCKED: Action Firewall returned HTTP ${http_code}." >&2
  exit 1
fi

if ! jq -e '.status == "SUCCEEDED" and .executed == true and (.shadow_mode != true)' response.json >/dev/null; then
  status=$(jq -r '.status // "UNKNOWN"' response.json)
  reason=$(jq -r '.reason_code // .failure_reason // .error // "N/A"' response.json)
  action_id=$(jq -r '.action_id // "N/A"' response.json)
  shadow=$(jq -r '.shadow_mode // false' response.json)
  echo "BLOCKED: status=${status} reason=${reason} action_id=${action_id} shadow_mode=${shadow}" >&2
  exit 1
fi

echo "ALLOW: MR #${TARGET_MR_ID} (${TARGET_HEAD_SHA}) passed online Action Firewall gate."
```

---

## 5. Unblocking After `+1` Human Approval

When a change enters `PENDING_APPROVAL`, DingTalk / Feishu notifies the engineering group with a deep link to the Action Firewall Console. Because `disallow_self_approval: true` is enabled on the policy, the author cannot self-approve (`403 SELF_APPROVAL_FORBIDDEN`); a teammate (`+1`) must approve.

Once the teammate approves and Action Firewall rechecks fresh facts against `TARGET_HEAD_SHA`, unblock delivery using either pattern:

1. **Manual Stage Re-run (Simplest)**: Click **重试 (Retry)** on the blocked Yunxiao Flow gate task. Because the action is bound deterministically to `target.id` + `head_sha`, the approved commit passes cleanly while any new unreviewed commit forces a fresh evaluation.
2. **Automated Executor Callback (Zero-Touch)**: Configure a downstream HTTP Executor on `action-firewall serve` to call the Codeup Commit Check / Yunxiao Pipeline Webhook API after approval and execution succeed, automatically turning the MR check green or triggering the next deployment stage.
