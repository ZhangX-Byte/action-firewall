# Action Firewall

[Website](https://zhangx-byte.github.io/action-firewall/) · [Try Live Demo](https://zhangx-byte.github.io/action-firewall/demo/) · [Interactive playground](https://zhangx-byte.github.io/action-firewall/#playground) · [Downloads](https://github.com/ZhangX-Byte/action-firewall/releases/latest)

Go implementation of the v1.0 Action Firewall: a business-agnostic control layer
for agent tool calls.

Hardcode your happy paths. Action Firewall is for the messy 10%—legacy
migrations, unstructured disputes, cross-system reconciliations—where you
already rely on AI to glue things together, and cannot afford to let AI grade
its own homework before touching real money or production state.

## Quickstart

**[Try the live console in your browser](https://zhangx-byte.github.io/action-firewall/demo/)** · Run the 680 CNY refund, open it in Action Inbox, approve it, then check Audit Explorer.

The live demo runs the Go engine and synthetic backend in a dedicated WebAssembly worker per tab. It uses in-memory storage and in-process request handling. Refreshing, closing the tab or leaving it idle for 20 minutes clears the session. Use sample data only. For HTTP and MCP clients, run the local demo below.

### Option 1: 5-Second Local Trial (No Docker, No MySQL)

Download the single static binary (with the full React Web Console embedded) and launch the in-memory trial mode:

```sh
curl -fsSL https://raw.githubusercontent.com/ZhangX-Byte/action-firewall/main/scripts/install.sh | sh
action-firewall demo
# Open http://127.0.0.1:8080
```

> **Note:** `action-firewall demo` uses a thread-safe in-memory store and a local loopback demo backend—ideal for evaluating the full workflow in seconds, **not for production**. Production deployments must use `action-firewall serve` backed by MySQL 8.0+ (fully verified on MySQL 8.4).
>
> Installing from source via `go install` only embeds the minimal placeholder HTML (so `go test ./...` stays Node-free). For the full Web Console in a single binary, use `scripts/install.sh` or download a prebuilt archive from GitHub Releases.

#### Uninstall the standalone binary

Stop the demo with `Ctrl+C`, then run the following command to remove the binary. Audit logs, configuration, and MySQL data are preserved.

```sh
curl -fsSL https://raw.githubusercontent.com/ZhangX-Byte/action-firewall/main/scripts/uninstall.sh | sh
```

The script checks `/usr/local/bin` and `$HOME/.local/bin`. If both contain a copy or you used a custom directory, replace the final `| sh` with `| INSTALL_DIR="/path/to/bin" sh` to select the directory. The script never invokes `sudo`.

### Option 2: Full Stack with MySQL 8.0+ (Docker Compose, verified on MySQL 8.4)

Launch the full stack—MySQL 8.0+ (Compose ships MySQL 8.4), the demo downstream backend, the Action Firewall
daemon (`serve`), and the embedded React Web Console—in one command:

```sh
docker compose up --build
```

Open **http://127.0.0.1:8080**. Demo mode starts in the Playground as Finance Approver. Run the ¥680 refund, approve it, and compare the Live Ledger with the audit trail. For a dual approval, switch to Security in the Inbox and approve separately.

**Reset Demo** starts a fresh round for everyone on this server. Compose preserves previous MySQL rows and audit records under their original demo tenant. Restarting only the firewall keeps the current round. Replacing the in-memory demo backend starts a new one. Browser demos are isolated per tab.

Explore the console:

- **Overview (`/`)** — real-time intent counts, CEL P95 latency, and auto-refreshing intent table.
- **Action Inbox (`/inbox`)** — approve/reject `PENDING_APPROVAL`, review/release `QUARANTINED`, and reconcile `UNKNOWN`.
- **Policy Studio (`/policies`)** — edit YAML drafts, run sandbox `Validate CEL`, and view `Visual Replay Diff`.
- **Audit Explorer (`/audit`)** — search hash-stamped, token-redacted JSONL events and export JSONL/CSV.
- **Demo Playground (`/playground`)** — trigger real end-to-end scenarios through `/v1/actions/submit`.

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
| CI/CD merge gate | Automated & agent PR merges (`eval --ci-exit-code` + online gate) | [YAML](blueprints/ci-merge-gate.yaml) |

The `internal/` kernel contains zero domain-specific types or tool names:

- `internal/envelope`: protocol-neutral `ActionEnvelope` (`trusted_context` vs
  `untrusted_action`), schema validation, canonical action hashing, and
  deterministic HMAC-SHA256 `IdempotencyKey` derivation.
- `internal/identity`: transport-authenticated identity binding (`actor`,
  `subject`, `agent`) and static API-key fingerprinting.
- `internal/facts`: generic L2 Fact Provider protocol (`POST /facts`) with
  tenant/target binding, requested-fact whitelisting, freshness, size limits,
  and snapshot hashing.
- `internal/policy`: bounded CEL policy compiler and evaluator (`deny >
  quarantine > approve > allow`, no first-match short circuit, post-approval
  recheck grants).
- `internal/staging`: `Action Intent` state machine, single-use signed approval
  tokens, and predefined time-window counter specifications.
- `internal/storage/mysql`: MySQL 8.0+ / InnoDB (`READ COMMITTED`, fully verified on MySQL 8.4) three-table
  repository (`idempotency_slots`, `action_intents`, `approval_grants`).
- `internal/executor`: generic downstream `Executor` interface, HTTP adapter,
  one-time scoped execution credentials, and `UNKNOWN` timeout classification.
- `internal/mcp`: dynamic MCP Proxy built on the official MCP Go SDK.
- `internal/audit`: append-only JSONL audit writer with per-event SHA-256 hashes
  and token-fingerprint redaction.
- `internal/notify`: physically isolated informational notification dispatcher
  (`generic` + HMAC, `feishu`, `slack`, `dingtalk`, `wecom`) with bounded async
  queue, 3s timeout, redirect blocking, Shadow Mode suppression, and strict
  redaction (never receives plaintext approval tokens).

The customer-service refund demonstration lives under
`examples/refund-demo/` and `policies/refund.yaml`.

## Demo video

[![Watch the Action Firewall v0.1.0 demo on Bilibili](https://i0.hdslb.com/bfs/archive/03a96394e0f1b10e984fe7266da5aa1611885e8e.jpg)](https://www.bilibili.com/video/BV1yjUVzUEAW/)

[Watch the 40-second English demo on Bilibili](https://www.bilibili.com/video/BV1yjUVzUEAW/)

## v0.3.0 Team Governance & CI/SQL Gates

Building on `v0.2.0`–`v0.2.3`, `v0.3.0` adds:

- **Non-self approval (`disallow_self_approval`)**: policy-level or per-rule flag persisted in `action_intents.result_payload` (no schema change), enforced inside core `Service.Approve` *before* writing `approval_grants` or consuming single-use approval tokens (`403 SELF_APPROVAL_FORBIDDEN`).
- **Conservative pure-Go SQL lexer in CEL**: bounded 16 KiB `sql_op`, `sql_has_where`, and `sql_multi_stmt` helpers (fail-closed `UNKNOWN` on comments/quotes/subquery obfuscation, `SELECT FOR UPDATE`, `LOCK IN SHARE MODE`, `INTO OUTFILE/DUMPFILE`, `WITH` CTEs, and malformed/oversized input) plus [`blueprints/team-sql-write.yaml`](blueprints/team-sql-write.yaml).
- **CI/CD merge gate**: [`blueprints/ci-merge-gate.yaml`](blueprints/ci-merge-gate.yaml), deterministic `action-firewall eval --ci-exit-code` (`0=allow`, `10=approve`, `11=quarantine`, `12=deny`, `20=error`), and ready-to-use [`examples/ci-gate/`](examples/ci-gate/README.md).
- **Independent notification subsystem (`internal/notify/`)**: zero-dependency formatters for Generic Webhook (HMAC-SHA256), Feishu, Slack, DingTalk, and WeCom configured exclusively via server-side `ACTION_FIREWALL_NOTIFY_CHANNELS`, physically isolated from `ApprovalHook`, with redirect blocking, Shadow Mode suppression (`ACTION_FIREWALL_SHADOW_NOTIFY`), and URL/secret-free audit trails.

## v0.2.0 Full-Stack Control Plane

Building on the `v0.1.0` core verification release, `v0.2.0` adds:

- Independent `action-firewall serve` daemon with automatic idempotent SQL migrations (`migrations/002_*.sql`, `migrations/003_*.sql`).
- Generic REST submission (`POST /v1/actions/submit`) alongside Streamable HTTP MCP (`POST /mcp`).
- Full `QUARANTINED` manual review lifecycle (`QUARANTINED → REJECTED / RECHECKING` without ever overriding hard `deny` rules).
- Authenticated console & approval APIs (`/api/v1/*`) with route-scoped approver tokens and JSONL/CSV audit export.
- Embedded React + TypeScript + Tailwind Web Console (`internal/webui`) served directly from the Go binary (zero separate Nginx/Node container).
- Standalone `cmd/demo-backend` (`refund_order` & `settle_payee_balance`) and multi-stage `Dockerfile` + `docker-compose.yml`.

## Local checks

```sh
make test          # go vet ./... && go test -race ./...
make build-ui      # compile web/ and copy dist into internal/webui/dist
make build         # build bin/action-firewall and bin/demo-backend
go run ./cmd/action-firewall eval
go run ./cmd/action-firewall bench -n 10000
go run ./cmd/action-firewall replay -policy policies/refund.yaml
```

## Local Quickstart

The offline CLI commands require no private service or tunnel:

```sh
go run ./cmd/action-firewall eval
go run ./cmd/action-firewall bench -n 10000
go run ./cmd/action-firewall replay -policy policies/refund.yaml
```

To reproduce the MySQL integration environment locally, start MySQL 8.4 with
Docker, create the test database, apply the migration, and run the suite:

```sh
docker run -d --name action-firewall-mysql -p 3306:3306 \
  -e MYSQL_ROOT_PASSWORD=test -e MYSQL_DATABASE=action_firewall \
  -e MYSQL_ROOT_HOST=% mysql:8.4

until docker exec action-firewall-mysql mysqladmin ping -h 127.0.0.1 -uroot -ptest --silent; do sleep 2; done
docker exec -i action-firewall-mysql mysql -uroot -ptest action_firewall < migrations/002_generic_intents_mysql.sql
docker exec -i action-firewall-mysql mysql -uroot -ptest action_firewall < migrations/003_quarantine_review_mysql.sql
docker exec -i action-firewall-mysql mysql -uroot -ptest action_firewall < migrations/004_enterprise_hardening_mysql.sql
ACTION_FIREWALL_MYSQL_DSN='root:test@tcp(127.0.0.1:3306)/action_firewall?parseTime=true' \
  REQUIRE_MYSQL_TESTS=1 go test -v -race ./...
```

## MySQL 8.0+ integration tests (verified on MySQL 8.4)

Apply `migrations/002_generic_intents_mysql.sql` with an administrative MySQL
account (any legacy tables are preserved), start a local MySQL instance or an
SSH tunnel configured for your environment, and run the full suite including
all nine end-to-end demo paths:

```sh
ssh -N -L 13306:127.0.0.1:3306 <your-ssh-host>
set -a && . ./.env.local && set +a
go test -v -count=1 ./internal/storage/mysql ./examples/refund-demo
```
