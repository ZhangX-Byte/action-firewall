# Action Firewall

[Website](https://insight-into.life/) · [Try Live Demo](https://insight-into.life/demo/) · [Interactive playground](https://insight-into.life/#playground) · [Downloads](https://github.com/ZhangX-Byte/action-firewall/releases/latest) · [Release notes](https://github.com/ZhangX-Byte/action-firewall/releases) · [GitHub Pages mirror](https://zhangx-byte.github.io/action-firewall/)

Action Firewall records selected AI tool calls on your machine. On a team
gateway it can check business facts, notify a reviewer, request approval or
block a write. If the downstream result is uncertain, the gateway looks up
the original attempt instead of sending the write again.

## License

The current development line starting with **v1.6.0** is distributed under the
[Action Firewall Community License](LICENSE), with paid commercial licenses
available for uses outside its community grant. An individual may run a private
local instance for their own development and testing, including paid work and
MCP or CLI tools. A shared gateway for a commercial team, an operational
company CI/CD pipeline, live business processing, internal approvals or
production alerting requires a separate commercial license. See
[COMMERCIAL.md](COMMERCIAL.md) for the use matrix and licensing request steps.

**v1.5.0 and earlier releases remain under the Apache License 2.0**. Their
existing Apache rights continue to apply to the material released under those
terms. [NOTICE](NOTICE) describes the licensing boundary and third-party
notices. This repository's license files are informational and do not replace a
separate signed commercial agreement.

## Quickstart

### Choose where to start

| Where | First step | Evidence |
| --- | --- | --- |
| Personal | Install the binary, select a project and [enable a hook](docs/local-hooks.md) or [connect an MCP tool](docs/mcp.md) | Local activity and optional reminders; a client report is unverified |
| Engineering | [Check one CI revision](examples/ci-gate/) against trusted inputs | Offline decision or online check receipt; the repository controls the merge |
| Support and Finance | [Run the voucher sample](examples/voucher-service/) in a test installation | Two distinct reviewers for larger amounts; MySQL voucher and receipt |
| Enterprise | [Deploy and operate the gateway](docs/workspaces.md#upgrade-and-operate) | Tenant-scoped history, business receipts, query results and independently stored audit anchors |

### Start with a gateway record

Open **Records** and choose a request. **Notify me about similar requests**
adds an alert without changing whether the action runs. **Set execution rule**
compares a proposed approval, denial or allowance with recent requests from
your workspace. Review the affected workspaces and sample gaps before saving
a draft. Deployed Demo policies are preview-only. See [policy releases](docs/policy-releases.md)
and the [Skill workflow](docs/skill.md#start-from-a-gateway-record).

### Personal local mode (Codex & Claude Code records and reminders)

Since v1.7.0 an individual developer can record tool activity and set
local reminders in chosen projects without Docker, MySQL, OIDC, or model API
keys:

```sh
cd /path/to/your-project
action-firewall hooks plan --client claude-code --project .
action-firewall hooks install --client claude-code --project . --confirm DIGEST
action-firewall local
```

Open the one-time loopback URL printed in the terminal. Local hooks capture
only structured tool metadata (never prompts, file contents, diffs, raw shell
commands, or credentials), stay strictly on your machine, and are marked as
client-reported / outcome unverified. See [Local activity records and reminders](docs/local-hooks.md)
for Codex and Claude Code setup, privacy boundaries, pause/delete, and uninstall.

### Connect an existing MCP Server (v1.8.0)

If you already have a working `stdio` or trusted `Streamable HTTP` MCP Server,
discover it statically, preview tool contracts, attach selected tools for
observation, reminders, local deny, or gateway-controlled approval, and detach
cleanly at any time:

```sh
action-firewall mcp discover codex
action-firewall mcp plan codex --server ledger --tool ledger_write=notify
action-firewall mcp connect codex --server ledger --tool ledger_write=notify --apply
action-firewall mcp detach codex --server ledger --apply
```

See [Connect a coding tool to Action Firewall](docs/mcp.md) and the
self-contained four-mode walkthrough in
[examples/mcp-controlled-demo](examples/mcp-controlled-demo/README.md).

### Propose one change to a team (v2.0)

`action-firewall local --team https://review.example.org` adds a sign-in link
for this run. It does not synchronize projects or grant access. On a record or
reminder, choose **Prepare for team review**. Check the file contents, then
open a registered team action and choose **Review a personal configuration**.
Map one item to team fields, check the scope and compare recent requests.
Policy changes start as inactive drafts; alerts stop at preview. See
[workspaces, CLI examples and recovery](docs/workspaces.md).

### Set up Action Firewall with your AI assistant

With v1.6.0 or later, run `action-firewall init` and choose your AI client.
The skill uses your terminal language for setup. Choose English, Chinese,
Japanese or Korean explicitly with `--lang en`, `zh`, `ja` or `ko`.
Open your project and ask it to use the Action Firewall skill. Describe one
thing you ask AI to do and what you want to see. You can start with a record
of the action and decide later whether to add a notification or a review.

The [setup skill](docs/skill.md) works from a checkout or the standalone
binary. It previews changes and saves them locally after confirmation.
Recording real requests requires routing them through a configured gateway.

**[Try the live console in your browser](https://insight-into.life/demo/)**. Choose an identity to open the Inbox. The demo company starts with ten requests across two business scenarios. Switch accounts in the top bar to see which approvals each person can give.

The live demo runs the Go engine and synthetic backend in a dedicated WebAssembly worker per tab (with **EN / 中文 / 日本語 / 한국어** UI switching). It uses in-memory storage and in-process request handling. Refreshing, closing the tab or leaving it idle for 20 minutes clears the session. Use sample data only. For HTTP and MCP clients, run the local demo below.

### Option 1: 5-Second Local Trial (No Docker, No MySQL)

Download the single static binary (with the full React Web Console embedded) and launch the in-memory trial mode:

```sh
curl -fsSL https://raw.githubusercontent.com/ZhangX-Byte/action-firewall/main/scripts/install.sh | sh
action-firewall demo
# Open http://127.0.0.1:8080
```

On Windows PowerShell, use the Windows AMD64 release package:

```powershell
$installer = Join-Path $env:TEMP 'action-firewall-install.ps1'
Invoke-WebRequest https://raw.githubusercontent.com/ZhangX-Byte/action-firewall/main/scripts/install.ps1 -OutFile $installer
& $installer
Remove-Item $installer
# Open a new PowerShell window, then run:
action-firewall demo
```

> **Note:** `action-firewall demo` uses a thread-safe in-memory store and a local loopback demo backend—ideal for evaluating the full workflow in seconds, **not for production**. Production deployments must use `action-firewall serve` backed by MySQL 8.0+ (fully verified on MySQL 8.4).
>
> Installing from source via `go install` only embeds the minimal placeholder HTML (so `go test ./...` stays Node-free). For the full Web Console in a single binary, use `scripts/install.sh` on macOS/Linux, `scripts/install.ps1` on Windows, or download a prebuilt archive from GitHub Releases.

#### Connect a coding tool over MCP

With the demo running, use a second terminal to register it with your client.
For example, to connect Codex:

```sh
action-firewall mcp configure codex --demo --apply
```

Omit `--apply` to preview the change. Restart the client and look for
`action_firewall`. The client starts a stdio bridge to the running gateway.
Requests show up in the demo company’s Inbox. This requires a build with
`mcp configure`. The v1.1.0 release supports direct Streamable HTTP.

[Setup for Codex, Claude Code, Cursor, Antigravity, WorkBuddy Code and OpenCode](docs/mcp.md)
includes team credentials, a synthetic test request and removal.

#### Uninstall the standalone binary

Stop the demo with `Ctrl+C`, then run the following command to remove the binary. Audit logs, configuration, and MySQL data are preserved.

```sh
curl -fsSL https://raw.githubusercontent.com/ZhangX-Byte/action-firewall/main/scripts/uninstall.sh | sh
```

On Windows PowerShell:

```powershell
Invoke-WebRequest https://raw.githubusercontent.com/ZhangX-Byte/action-firewall/main/scripts/uninstall.ps1 -OutFile "$env:TEMP\action-firewall-uninstall.ps1"
& "$env:TEMP\action-firewall-uninstall.ps1"
Remove-Item "$env:TEMP\action-firewall-uninstall.ps1"
```

The macOS/Linux script checks `/usr/local/bin` and `$HOME/.local/bin`. Set `INSTALL_DIR` to use a custom Unix directory. On Windows, set `$env:INSTALL_DIR` before running `scripts/install.ps1` to choose a custom directory. Neither script invokes `sudo`.

### Option 2: Full Stack with MySQL 8.0+ (Docker Compose, verified on MySQL 8.4)

Launch the full stack in one command: MySQL 8.0+ (Compose ships MySQL 8.4), a job that applies the
migrations, the API with the embedded React Web Console, a worker that executes the actions, and the demo
downstream backend.

```sh
docker compose up --build
```

Open **http://127.0.0.1:8080**. The demo company uses one Inbox for both scenarios. Your approval routes determine which requests you can act on.

- **Engineering & Operations** — Alice can see her SQL and pull requests under *Waiting on others*. Bob can review them.
- **Payments & Finance** — the ¥680 refund requires Finance. The ¥5,200 refund requires both Finance and Security. Switching accounts never grants an approval.

The demo bar offers **Generate request** to submit additional synthetic requests through `/v1/actions/submit`. **Reset data** restores the two original scenarios in a fresh round and submits the ten initial requests again. Compose preserves previous MySQL rows and audit records under their original demo tenant. Restarting only the firewall keeps the current round. Replacing the in-memory demo backend starts a new one. Browser demos are isolated per tab.

Explore the console (available in **EN / 中文 / 日本語 / 한국어**):

- **Overview (`/overview`)** — real-time intent counts, CEL P95 latency, and auto-refreshing intent table.
- **Inbox (`/inbox`, the default page)** — search for a request, see who can act, approve or reject `PENDING_APPROVAL`, hand an approval over, review/release `QUARANTINED`, and reconcile `UNKNOWN`.
- **Alerts (`/alerts`)** — inspect non-blocking Watch alerts from submission through resolution, see per-channel delivery states (`NOTIFIED`, `PARTIAL`, `FAILED`, `SUPPRESSED`, `PREVIEW`, `NONE`), and track personal unread `High` / `Critical` alerts.
- **Delegations (`/delegations`)** — let somebody stand in for you, see [Approvals](docs/approvals.md).
- **Scenarios (`/scenarios`)** — group actions by business process. Bob and the platform admin can edit the groups and create local admission checks. Each action keeps the same rules across all its scenarios. External writes require a deployed action bundle.
- **Actions (`/actions`)** — inspect loaded tools, parameters, facts, approval settings, active rules, Watch summaries, and request history.
- **Policies (`/policies`)** — switch between **Decision Rules** and **Watch Rules** (with a zero-YAML Visual Watch Builder, 8-metric Dual-Track Replay Diff, and tenant-scoped `watch_admin` publishing). Policy admins publish decision rules here, see [Changing rules](#changing-rules).
- **Activity log (`/audit`)** — follow the hash-chained, token-redacted events of an action and export JSONL/CSV. Policy admins also see the events of the installation itself.

Copy `.env.example` to `.env` to customize ports, MySQL passwords, or production bearer-token maps.

## When NOT to Use

- Fixed rules and structured deterministic flows such as standard order
  placement or fixed-ratio splitting. Keep those paths hardcoded.
- Read-only analysis, Q&A, and summarization that do not move money or change
  business state.
- A single simple endpoint where a small `if amount > 500` rule is sufficient.

## When It Fits

Action Firewall is a fit when all three answers are yes.

1. Inputs are messy, cross-system, or unstructured, and hardcoding is
   expensive. AI already glues the workflow together or will soon do so.
2. The result touches money, ledger reconciliation, refunds, inventory, or
   production data.
3. The team is stuck between letting AI verify its own output and manually
   reviewing every case.

The [scenario blueprints](blueprints/README.md) show how the same kernel can
guard several classes of high-consequence action.

| Blueprint | Use it for | Policy |
| --- | --- | --- |
| Cross-system settlement | Parallel migration settlement and bank receipt writeback | [YAML](blueprints/cross-system-settlement.yaml) |
| Customer refund | Non-standard dispute refunds | [YAML](blueprints/customer-refund.yaml) |
| Reconciliation writeback | Automated matching with isolated exceptions | [YAML](blueprints/reconciliation-writeback.yaml) |
| Operations data fix | High-risk internal data corrections | [YAML](blueprints/ops-data-fix.yaml) |
| Team SQL write gate | Shared staging/prod SQL writes with conservative lexer & non-self approval | [YAML](blueprints/team-sql-write.yaml) |
| CI/CD merge gate | Automated PR/MR merges with [GitHub Actions, GitLab CI, and Alibaba Cloud Yunxiao examples](examples/ci-gate/README.md) | [YAML](blueprints/ci-merge-gate.yaml) |

## How it works

`action-firewall serve` accepts actions over REST and Streamable HTTP MCP.

1. **Submit.** It authenticates the caller, fetches facts from your provider,
   evaluates the policy and stores the decision. Nothing is sent downstream yet.
2. **Permit.** An `allow` permits the action at once. Otherwise people decide. An
   approval rule can require a different reviewer with `disallow_self_approval: true`.
3. **Recheck.** A worker claims the permitted action, fetches fresh facts and
   checks the policy again.
4. **Execute.** The worker stores that it is about to send, then sends the action
   once. If no clear answer comes back, the action is `UNKNOWN`.

Use `action-firewall serve --shadow-mode` to record decisions without invoking the
downstream executor.

### What is guaranteed

**While an action holds its idempotency slot, it is never sent downstream a second
time.** This holds when processes crash, freeze or run in parallel, when the
connection to MySQL breaks and when an answer is lost. Submitting the action again
returns the first one with `"replayed": true`.

The slot is released only when the action cannot have had an effect, or when a
reviewer confirms that with evidence. The guarantee relies on two things you
control: keep the idempotency fields of the action definition unchanged, and replace
`ACTION_FIREWALL_IDEMPOTENCY_SECRET` only [step by step](docs/operations/rotate-secrets.md),
or an old action looks new; and do not delete rows of `idempotency_slots`.

It does not mean that every action finishes alone. A person is still needed when:

- the policy asks for approval or quarantines the action;
- the recheck could not be done, for example because the fact provider is down. The
  action is quarantined and nothing was sent;
- the result is `UNKNOWN` and the downstream has no query endpoint, or 10 queries
  brought no answer;
- the downstream says "not applied" but does not check the expiry of credentials
  (`ACTION_FIREWALL_VERIFIES_CREDENTIAL` is not set): the first request could still land.

### Unknown results

With `ACTION_FIREWALL_QUERY_ENDPOINT` set, a worker asks the downstream what became
of an `UNKNOWN` action, after 30s and then less and less often. It only reads. The
protocol (`exec/v2`) is in [ADR 0001, section 4](docs/adr/0001-upgrade-to-v1.md#reconciliation).

An operator who did not request the action can resolve it under *Approvals* at any time, with
a reference to the
evidence: `SUCCEEDED`, `FAILED` (may not be submitted again) or `NOT_APPLIED`
(nothing happened; may be submitted again). `NOT_APPLIED` is refused until the
credential of the last attempt has expired. That conclusion needs clocks that agree
within 30 seconds between the gateway and the downstream, so keep them synchronized.

### Roles

`serve` does everything in one process. To run several, start each with `--role`
or `ACTION_FIREWALL_ROLE`:

| Role | Does |
| --- | --- |
| `api` | Answers callers and approvers, serves the console. Executes nothing. |
| `worker` | Executes, asks about unknown results, expires overdue actions, delivers messages. Offers only `/healthz` and `/readyz`. |
| `all` (default) | Both. |

Run at least one worker: without it, permitted actions wait and expire after 5
minutes. If you deploy new files, replace the workers first and the `api` processes right after:
the files of the workers decide about actions that wait, and an `api` process with other files
cannot approve them (`409 policy_changed`). Any number of processes can share one database. They all need **the same
settings and secrets**. Apply migrations once before they start, with
`action-firewall migrate`. Give a process 90 seconds to stop; it finishes what it has
begun and logs the exact figure for its settings.

**Upgrading to v2.0.0:** Back up MySQL and run the new binary with
`action-firewall migrate -migrations /path/to/v2.0.0/migrations` before restarting
workers and APIs. Use the SQL files from the same release archive or source tag;
the quick-install scripts install only the executable. Migration 013 adds the
tenant-scoped preview index and is required when upgrading from v1.8.0.
See the [compatibility and rollback matrix](docs/workspaces.md#compatibility).
Controlled MCP bundles that name a query tool
also require its [separate read-only contract digest](docs/mcp.md#controlled-query-contract).

### Your own tools

An **action bundle** is a directory with everything the gateway needs for one tool: its
arguments, its rules, who may use it, and the services that supply facts and execute it.

```sh
action-firewall bundle check examples/actions    # needs no database
action-firewall serve --actions-dir examples/actions
```

Beyond the rules themselves a bundle can have

- **limits**, such as at most 10,000 per person and day. Actions that wait for an approval
  count, so nobody gets around a limit by submitting many at once;
- an **SQL gate** for tools that take MySQL statements. A real parser refuses second
  statements, other tables, files, variables and unknown functions. Rules can then allow
  only statements that name their rows, such as `WHERE id = 42`. It reads text and does not
  know how many rows are affected, so it adds to the rights of the database user and does not
  replace them.

[**Action bundles**](docs/action-bundles.md) is the reference, with every key, the protocols
for your services, an example that runs and a checklist. Without `--actions-dir` the gateway has
one tool, from `-definition` and `-policy`.

### Changing rules

Rules come from the policy file of a tool until somebody publishes others in the console. There a
release is compared with the actions of the last days, watched in shadow, approved by a second
person and activated in all processes. Actions that wait are evaluated again. Going back takes one
person and a reason. It needs two approvers with `"policy_admin": true`, and their releases are
valid for all tenants. [**Policy releases**](docs/policy-releases.md) says what that proves and what
it does not.

To observe or report on keywords and conditions without pausing or altering business decisions, add
an optional [`watches.yaml`](docs/action-bundles.md#watchesyaml) to a bundle or manage tenant-scoped
**Watch Rules** in `/policies` with `"watch_admin": true` (see [v1.3.0 release notes](docs/releases/v1.3.0.md)).

### Approvals and people

Approvers and callers sign in with fixed tokens or with [your identity provider](docs/operations/sign-in.md)
(OIDC). An approver can hand one action over to somebody else or let a person stand in for up to 14
days, and a tool can send a reminder when an action waits too long:
[**Approvals while people are away**](docs/approvals.md).

### API for callers

| Request | Answer |
| --- | --- |
| `POST /v2/actions` | `202` as soon as the decision is stored. With `Prefer: wait=N` (up to 30 seconds) it waits for the result: `200` if it is final, otherwise `202`. |
| `GET /v2/actions/{id}` | The current state of your own action. Everything else is `404`. |
| `POST /v2/actions/{id}/cancel` | Cancels an action that waits for approval or for a worker, otherwise `409`. |
| `POST /v1/actions/submit` | As before. Waits up to `ACTION_FIREWALL_SYNC_WAIT`, then answers `202` if the action is still running. |
| `POST /mcp` | One tool per action, and `get_action_status`. |

```sh
curl -sS -X POST "$URL/v2/actions" -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' -H 'Prefer: wait=20' \
  -d '{"tool":{"name":"refund_order"},"target":{"type":"order","id":"order_ok"},"arguments":{"amount":100,"currency":"CNY"}}'
# {"action_id":"act_...","state":"SUCCEEDED","decision":"allow","terminal":true,"replayed":false,...}
```

Look at `state`, not at the HTTP status. While `terminal` is `false` the action can
still change, so ask again. If the slot belongs to a different action, or to one of
another caller, the answer is `409 IDEMPOTENCY_CONFLICT`.

For services and clients in Go there is [an SDK](docs/sdk.md). It also has the other side: the fact
endpoint, the execution endpoint and the webhook receiver. `action-firewall conformance` tests a
running service in any language.

### Configuration

[`.env.example`](.env.example) lists the settings. These control execution; a value
out of range stops the start.

| Variable | Default | Meaning |
| --- | --- | --- |
| `ACTION_FIREWALL_EXECUTION_TIMEOUT` | `30s` | How long one downstream call may take |
| `ACTION_FIREWALL_CREDENTIAL_TTL` | `1m` | How long the downstream accepts its credential; at least 10s more than the timeout |
| `ACTION_FIREWALL_EXECUTION_WINDOW` | `5m` | How long a permitted action may wait for a worker |
| `ACTION_FIREWALL_SYNC_WAIT` | `30s` | How long v1 submit, approve and release wait for the result |
| `ACTION_FIREWALL_WORKER_CONCURRENCY` | `8` | How many actions a worker executes at once |
| `ACTION_FIREWALL_WORKER_POLL` | `1s` | How often a worker looks for work of other processes |
| `ACTION_FIREWALL_SWEEP_INTERVAL` | `15s` | How often overdue and interrupted actions are looked for |
| `ACTION_FIREWALL_QUERY_ENDPOINT` | none | Read-only endpoint for unknown results |
| `ACTION_FIREWALL_VERIFIES_CREDENTIAL` | `false` | The downstream refuses an expired credential when it applies an action. Its clock and those of the gateway must agree within 30s |
| `ACTION_FIREWALL_APPROVAL_WEBHOOK_URL`, `ACTION_FIREWALL_RESULT_WEBHOOK_URL` | none | Signed webhooks |
| `ACTION_FIREWALL_WEBHOOK_SECRET` | none | At least 32 bytes, required with a webhook |
| `ACTION_FIREWALL_..._SECRET_PREVIOUS` | none | The secret that is being replaced. The order matters and differs: follow [Rotating secrets](docs/operations/rotate-secrets.md) |
| `ACTION_FIREWALL_OIDC_CONFIG` | none | File with the issuers whose tokens count, see [Sign-in](docs/operations/sign-in.md) |
| `ACTION_FIREWALL_METRICS_ADDR` | none | Address of the listener for Prometheus, see [Metrics](docs/operations/metrics.md) |
| `ACTION_FIREWALL_ANCHOR_DIR`, `ACTION_FIREWALL_ANCHOR_WEBHOOK_URL` | none | Copy of the [audit anchors](docs/operations/audit-anchors.md) outside of the database |
| `ACTION_FIREWALL_OUTBOX_RETENTION` | `720h` | How long delivered messages are kept, see [Retention](docs/operations/retention.md) |
| `ACTION_FIREWALL_ASK_FIRST` | `false` | Only [after a restore](docs/operations/backup-restore.md#after-a-restore): ask the downstream before every execution |
| `ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS` | `false` | Start although idempotency slots of an unknown secret exist. Actions behind them can then be submitted twice |

Two commands for operators use the settings of `serve`:

```bash
action-firewall secrets rekey-slots            # before the previous idempotency secret is dropped
action-firewall policy use-file TOOL -reason TEXT  # a tool goes back from a published policy to its file
```

### Webhooks and audit

Webhooks and channel messages are stored together with the change they report. A failed
delivery is repeated, up to 12 times in all, so a message can arrive twice. Check `X-AF-Signature` and ignore an `event_id` you have
seen; [`internal/webhook`](internal/webhook/webhook.go) has the check in `Verify`. The
approval webhook contains approval tokens, so send it only to a system you trust.

Audit events are stored in MySQL in the same transaction as the change, as one hash
chain per action. The JSONL file is a copy, which `ACTION_FIREWALL_AUDIT_PATH=off` turns
off. `action-firewall audit verify` recomputes the chains and finds events that were
changed, inserted or removed. Every hour an [anchor](docs/operations/audit-anchors.md) covers the
ends of all chains, so a chain that was cut or removed is found too. Keep a copy of the anchors
outside of the database: without it, somebody who can write to the whole database can forge both.

### Running it

| Document | For |
| --- | --- |
| [Sign-in with OIDC](docs/operations/sign-in.md) | accounts of your identity provider |
| [Rotating secrets](docs/operations/rotate-secrets.md) | replacing a secret while running |
| [Backup and restore](docs/operations/backup-restore.md) | read it **before** you need it: a restored gateway can execute actions twice |
| [Audit anchors](docs/operations/audit-anchors.md) | proof that nobody has shortened the audit log |
| [Metrics](docs/operations/metrics.md), [alert rules](docs/operations/alerts.yml), [runbook](docs/operations/runbook.md) | knowing when a person is needed |
| [Capacity](docs/operations/capacity.md), [Retention](docs/operations/retention.md) | load, disk space, what is deleted |
| [Release notes of v1.0](docs/releases/v1.0.0.md) | what stays stable in all of 1.x, upgrade, limits |

### Core components

- `internal/envelope`: protocol-neutral `ActionEnvelope` (`trusted_context` vs
  `untrusted_action`), schema validation, canonical action hashing, and
  deterministic HMAC-SHA256 `IdempotencyKey` derivation.
- `sdk`: the public Go package for services and callers.
- `internal/identity`: transport-authenticated identity binding (`actor`,
  `subject`, `agent`) and static API-key fingerprinting.
- `internal/oidc`: identities from the signed tokens of OpenID Connect issuers.
- `internal/metrics`: counters and gauges in the text format of Prometheus.
- `internal/facts`: generic L2 Fact Provider protocol (`POST /facts`) with
  tenant/target binding, requested-fact whitelisting, freshness, size limits,
  and snapshot hashing.
- `internal/policy`: bounded CEL policy compiler and evaluator (`deny >
  quarantine > approve > allow`, no first-match short circuit, post-approval
  recheck grants).
- `internal/bundle`: reads and checks action bundles.
- `internal/release`: the life of a policy release and the report of its validation.
- `internal/keys`: secrets with their key ids, two of each kind during a rotation.
- `internal/inspect`: what rules can know about an SQL statement; the MySQL parser is in
  `mysqlsql` and only part of native builds.
- `internal/staging`: `Action Intent` state machine, single-use signed approval
  tokens, limits, and predefined time-window counter specifications.
- `internal/firewall`: every step an action goes through, from submit to
  reconciliation.
- `internal/worker`: decides when those steps run (claims, polls, sweeps, message
  delivery, shutdown).
- `internal/ports`: what the engine needs from a store, with the exact semantics.
- `internal/storage`: MySQL 8.0+ / InnoDB (`READ COMMITTED`, fully verified on MySQL
  8.4) and in-memory stores. Both use the transitions in `lifecycle` and pass the same
  suite in `storetest`.
- `internal/executor`: generic downstream `Executor` interface, HTTP adapter,
  one-time scoped execution credentials, and `UNKNOWN` timeout classification.
- `internal/mcp`: dynamic MCP Proxy built on the official MCP Go SDK.
- `internal/audit`: audit events, their SHA-256 hash chains, the optional JSONL copy
  and token-fingerprint redaction.
- `internal/webhook`: signed webhooks and their verification.
- `internal/notify`: physically isolated informational notification dispatcher
  (`generic` + HMAC, `feishu`, `slack`, `dingtalk`, `wecom`) with a 3s
  timeout, redirect blocking, Shadow Mode suppression, and strict
  redaction (never receives plaintext approval tokens). In a chat the texts of a caller
  are one line without markup; a `generic` receiver gets them as they are.

The customer-service refund demonstration lives under
`examples/refund-demo/` and `policies/refund.yaml`.

## Demo video

[![Watch the Action Firewall v0.1.0 demo on Bilibili](https://i0.hdslb.com/bfs/archive/03a96394e0f1b10e984fe7266da5aa1611885e8e.jpg)](https://www.bilibili.com/video/BV1yjUVzUEAW/)

[Watch the 40-second English demo on Bilibili](https://www.bilibili.com/video/BV1yjUVzUEAW/)

## Local checks & MySQL integration tests

```sh
make test          # go vet ./... && go test -race ./...
cd web && npm test # tests of the console logic
make build-ui      # compile web/ and copy dist into internal/webui/dist
make build         # build bin/action-firewall and bin/demo-backend
go run ./cmd/action-firewall eval
go run ./cmd/action-firewall bench -n 10000
go run ./cmd/action-firewall replay -policy policies/refund.yaml
```

The offline CLI commands (`eval`, `bench`, `replay`) require no database, private service, or tunnel.

To reproduce the MySQL integration environment locally, start MySQL 8.4 with
Docker, create the test database, apply the migrations, and run the suite:

```sh
docker run -d --name action-firewall-mysql -p 3306:3306 \
  -e MYSQL_ROOT_PASSWORD=test -e MYSQL_DATABASE=action_firewall \
  -e MYSQL_ROOT_HOST=% mysql:8.4

until docker exec action-firewall-mysql mysqladmin ping -h 127.0.0.1 -uroot -ptest --silent; do sleep 2; done
for file in migrations/*.sql; do
  docker exec -i action-firewall-mysql mysql -uroot -ptest action_firewall < "$file"
done
ACTION_FIREWALL_MYSQL_DSN='root:test@tcp(127.0.0.1:3306)/action_firewall?parseTime=true' \
  REQUIRE_MYSQL_TESTS=1 go test -v -race ./...
```

## MySQL 8.0+ integration tests (verified on MySQL 8.4)

For an existing test database, apply every file in `migrations/` in the
order shown above. Most tests create a database of their own next to it
(`af_test_...`) and drop it afterwards, so the user needs the right to create and drop
databases. Use a server without production data. Connect directly or through an SSH
tunnel:

```sh
ssh -N -L 13306:127.0.0.1:3306 <your-ssh-host>
set -a && . ./.env.local && set +a
go test -v -count=1 ./internal/storage/mysql ./examples/refund-demo
```

`internal/faulttest` starts real processes, kills and suspends them, cuts their
connections to MySQL and then checks that nothing was sent twice. The soak test does so
at random for as long as you like. Both create triggers and look at the locks of the server,
so use the root account of a server that is only for tests. On a computer with few cores they
need more than the 10 minutes that `go test` allows by default:

```sh
go test -count=1 -timeout 40m ./internal/faulttest
ACTION_FIREWALL_SOAK=3m go test -count=1 -timeout 40m -run TestSoak ./internal/faulttest
```
