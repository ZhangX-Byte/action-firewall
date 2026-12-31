# Action Firewall v1.8.0 — Controlled MCP Write Example (Zero Accounts)

This self-contained example demonstrates all **four** user choices on the **same write tool** (`ledger_write`) against an independent MCP Server backed by a local JSONL write ledger — with no cloud accounts, no AI API keys, and no external notification services required.

## Four modes on `ledger_write`

| Choice | How to trigger | Downstream ledger writes |
| --- | --- | --- |
| 1. **Record only** | Attach `ledger_write=observe` in personal proxy, OR controlled call with `amount < 50` | `1` (recorded locally, 0 alerts) |
| 2. **Notify and continue** | Attach `ledger_write=notify` (binding-scoped local in-app reminder for this connection & tool only; desktop/external alerts stay off), OR controlled call with `50 <= amount < 100` | `1` (recorded + local reminder / watch triggered) |
| 3. **Pause for approval** | Attach `ledger_write=controlled` to a running gateway (`protocol: mcp/v1` with pinned `mcp_tool_contract_sha256`) and call with `100 <= amount < 10000` | `0` until approved → `1` after distinct reviewer approval |
| 4. **Direct deny** | Attach `ledger_write=deny` in personal proxy, OR controlled call with `amount >= 10000` | `0` |

## Shared setup (fresh temporary directory)

Run every step in a fresh temporary directory without touching any real client configuration:

```sh
DEMO_DIR=$(mktemp -d /tmp/af-mcp-demo-XXXXXX)
export AF_LOCAL_DISABLE_DESKTOP_NOTIFY=1
export LEDGER_MCP_TOKEN="local-demo-downstream-token-0123456789"

# Build the standalone Action Firewall CLI and independent ledger MCP server
go build -buildvcs=false -o "$DEMO_DIR/action-firewall" ./cmd/action-firewall
go build -buildvcs=false -o "$DEMO_DIR/ledger-mcp-server" ./examples/mcp-controlled-demo/server
```

### Step 1. Validate the controlled `mcp/v1` bundle

The example pins `ledger_write` with `mcp_tool_contract_sha256` and the
read-only `ledger_query` with `mcp_query_tool_contract_sha256`. For your
own server, [review both contracts](../../docs/mcp.md#controlled-query-contract)
before replacing either digest.

```sh
"$DEMO_DIR/action-firewall" bundle check examples/mcp-controlled-demo/actions
```

### Step 2. Start the independent Streamable HTTP MCP Server with a persistent JSONL ledger

```sh
"$DEMO_DIR/ledger-mcp-server" \
  -transport http \
  -addr 127.0.0.1:18950 \
  -ledger "$DEMO_DIR/ledger.jsonl" \
  -token-env LEDGER_MCP_TOKEN &
LEDGER_PID=$!
```

---

## Path A: Personal local observation, reminder, and local deny (no gateway/MySQL required)

### Step 3A. Create a clean client config, preview statically (0 spawns), probe explicitly, attach, and verify

```sh
cat > "$DEMO_DIR/mcp-personal.json" <<'EOF'
{
  "mcpServers": {
    "ledger": {
      "url": "http://127.0.0.1:18950/mcp"
    }
  }
}
EOF

# Static discovery (never launches processes or prints secrets):
"$DEMO_DIR/action-firewall" mcp discover cursor \
  --config "$DEMO_DIR/mcp-personal.json" --data-dir "$DEMO_DIR/data"

# Static preview (never launches processes or contacts the server):
"$DEMO_DIR/action-firewall" mcp plan cursor \
  --config "$DEMO_DIR/mcp-personal.json" --data-dir "$DEMO_DIR/data" \
  --server ledger --tool ledger_write=notify \
  --allow-loopback --upstream-token-env LEDGER_MCP_TOKEN

# Explicit active probe to inspect tools and compute contract_sha256:
"$DEMO_DIR/action-firewall" mcp plan cursor \
  --config "$DEMO_DIR/mcp-personal.json" --data-dir "$DEMO_DIR/data" \
  --server ledger --tool ledger_write=notify \
  --probe --allow-loopback --upstream-token-env LEDGER_MCP_TOKEN

# Attach after review (records local metadata and emits binding-scoped in-app reminders):
"$DEMO_DIR/action-firewall" mcp connect cursor \
  --config "$DEMO_DIR/mcp-personal.json" --data-dir "$DEMO_DIR/data" \
  --server ledger --tool ledger_write=notify \
  --allow-loopback --upstream-token-env LEDGER_MCP_TOKEN --apply

# Check diagnostics:
"$DEMO_DIR/action-firewall" mcp status --data-dir "$DEMO_DIR/data"
```

Start `"$DEMO_DIR/action-firewall" local --data-dir "$DEMO_DIR/data"` to inspect records/reminders and switch `ledger_write` live between **Record only** (`observe`), **Record + remind** (`notify`), and **Local deny** (`deny`).

### Step 4A. Detach Path A cleanly (required before re-attaching the same `ledger` entry in Path B)

Action Firewall refuses to wrap an entry that already invokes `action-firewall mcp proxy` (recursive loop protection). Detach first when switching an existing entry to controlled mode, or use the separate clean config file shown in Path B below:

```sh
"$DEMO_DIR/action-firewall" mcp detach cursor \
  --config "$DEMO_DIR/mcp-personal.json" --data-dir "$DEMO_DIR/data" \
  --server ledger --apply
```

---

## Path B: Controlled execution (approval + `UNKNOWN` reconciliation via real gateway & MySQL)

> **Important distinction:** `mcp connect --apply` writes the local client proxy attachment and returns a local attachment receipt. Actually evaluating policies, pausing for human approval, executing via Worker, and reconciling `UNKNOWN` requires a running Action Firewall gateway (`action-firewall serve -actions-dir examples/mcp-controlled-demo/actions`) backed by MySQL 8.4 and a Worker, with `AF_CALLER_TOKEN` set separately from `LEDGER_MCP_TOKEN`.

### Step 3B. Attach a clean client config to the controlled gateway

```sh
cat > "$DEMO_DIR/mcp-controlled.json" <<'EOF'
{
  "mcpServers": {
    "ledger": {
      "url": "http://127.0.0.1:18950/mcp"
    }
  }
}
EOF

"$DEMO_DIR/action-firewall" mcp connect cursor \
  --config "$DEMO_DIR/mcp-controlled.json" --data-dir "$DEMO_DIR/data" \
  --server ledger --tool ledger_write=controlled \
  --gateway-url http://127.0.0.1:8080/mcp \
  --gateway-target ledger_write=ledger-main \
  --allow-loopback --upstream-token-env LEDGER_MCP_TOKEN --apply
```

With the gateway + MySQL 8.4 + Worker running and `AF_CALLER_TOKEN` exported:
- `amount = 20`: allowed and written once to `$DEMO_DIR/ledger.jsonl`.
- `amount = 60`: allowed, written once, and raises the `watch-medium-small-write` watch alert.
- `amount = 500`: returns `PENDING_APPROVAL` + `action_id` immediately (0 writes in `$DEMO_DIR/ledger.jsonl`); poll `get_action_status`, approve as a distinct reviewer, and verify exactly 1 write; if the downstream schema changes before execution, the pinned `mcp_tool_contract_sha256` blocks execution with 0 writes.
- `amount = 50000`: denied immediately with 0 writes.
- Lost response (`-fault drop_after_write`): enters `UNKNOWN` with 0 automatic retries and reconciles via read-only `ledger_query` without adding a second write.
- If `ledger_query` changes after review or stops declaring read-only access, the worker leaves the result unresolved without calling it.

### Step 4B. Reversible detach and cleanup

```sh
"$DEMO_DIR/action-firewall" mcp detach cursor \
  --config "$DEMO_DIR/mcp-controlled.json" --data-dir "$DEMO_DIR/data" \
  --server ledger --apply

kill "$LEDGER_PID" 2>/dev/null || true
rm -rf "$DEMO_DIR"
```
