# Action Firewall

Go implementation of the v1.0 Action Firewall: a business-agnostic control layer
for agent tool calls.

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
- `internal/storage/mysql`: MySQL 8.4 / InnoDB (`READ COMMITTED`) three-table
  repository (`idempotency_slots`, `action_intents`, `approval_grants`).
- `internal/executor`: generic downstream `Executor` interface, HTTP adapter,
  one-time scoped execution credentials, and `UNKNOWN` timeout classification.
- `internal/mcp`: dynamic MCP Proxy built on the official MCP Go SDK.
- `internal/audit`: append-only JSONL audit writer with per-event SHA-256 hashes
  and token-fingerprint redaction.

The customer-service refund demonstration lives under
`examples/refund-demo/` and `policies/refund.yaml`.

## Demo video

[![Watch the Action Firewall v0.1.0 demo on Bilibili](https://i0.hdslb.com/bfs/archive/03a96394e0f1b10e984fe7266da5aa1611885e8e.jpg)](https://www.bilibili.com/video/BV1yjUVzUEAW/)

[Watch the 40-second English demo on Bilibili](https://www.bilibili.com/video/BV1yjUVzUEAW/)

## v0.1.0 Core Verification Release

This release is the core verification version. It provides the `eval`, `bench`,
and `replay` CLI commands, the generic Action Intent state machine, MySQL 8.4
integration, policy evaluation, MCP adaptation, and the refund demonstration.
The production independent HTTP `serve` entry point, Dockerfile, and automated
CI workflow are planned for v0.2.

## Local checks

```sh
go test ./...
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
ACTION_FIREWALL_MYSQL_DSN='root:test@tcp(127.0.0.1:3306)/action_firewall?parseTime=true' \
  REQUIRE_MYSQL_TESTS=1 go test -v -race ./...
```

## MySQL 8.4 integration tests

Apply `migrations/002_generic_intents_mysql.sql` with an administrative MySQL
account (any legacy tables are preserved), start a local MySQL instance or an
SSH tunnel configured for your environment, and run the full suite including
all nine end-to-end demo paths:

```sh
ssh -N -L 13306:127.0.0.1:3306 <your-ssh-host>
set -a && . ./.env.local && set +a
go test -v -count=1 ./internal/storage/mysql ./examples/refund-demo
```
