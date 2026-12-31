# Connect a coding tool to Action Firewall

Use a client that supports stdio or connect directly to the gateway over
Streamable HTTP. Both transports use the same `/mcp` endpoint, caller permissions,
policies, execution workers and audit trail. Only actions submitted to this
gateway are checked. Restrict any direct write paths available to the agent.

## Local demo

Run `action-firewall mcp --help` to check that your binary includes the bridge.
For v1.1.0, use [direct HTTP](#direct-http) or build from this checkout with
`go build -o ./action-firewall ./cmd/action-firewall`. Use `./action-firewall` in
place of `action-firewall` below for a local build. Building from a clean checkout
embeds the placeholder UI. To include the console, follow the web build steps
in the [Dockerfile](../Dockerfile) in a separate checkout.

Start the synthetic gateway and leave it running.

```sh
action-firewall demo
```

Close the client before updating its settings. In a second terminal run **one**
command for the client you use. Remove `--apply` to preview the entry without
writing a file.

| Client | Command | Default user configuration |
| --- | --- | --- |
| [Codex](https://developers.openai.com/codex/mcp/) | `action-firewall mcp configure codex --demo --apply` | `~/.codex/config.toml` |
| [Claude Code](https://code.claude.com/docs/en/mcp) | `action-firewall mcp configure claude-code --demo --apply` | `~/.claude.json` |
| [Cursor](https://cursor.com/docs/context/mcp) | `action-firewall mcp configure cursor --demo --apply` | `~/.cursor/mcp.json` |
| [Antigravity](https://antigravity.google/docs/mcp/) | `action-firewall mcp configure antigravity --demo --apply` | `~/.gemini/config/mcp_config.json` |
| [WorkBuddy Code CLI](https://www.workbuddy.cn/docs/cli/mcp) | `action-firewall mcp configure workbuddy --demo --apply` | `~/.codebuddy/.mcp.json` |
| [OpenCode](https://opencode.ai/docs/mcp-servers/) | `action-firewall mcp configure opencode --demo --apply` | `~/.config/opencode/opencode.json` or existing `opencode.jsonc` |

The installer respects `CODEX_HOME` and `XDG_CONFIG_HOME` for Codex and
OpenCode respectively. Use `--config FILE` for another location. WorkBuddy's
[IDE](https://www.workbuddy.cn/docs/ide/User-guide/MCP) uses a different file,
`~/.codebuddy/mcp.json`. The [desktop connector](https://open.workbuddy.cn/docs/connector)
is managed separately. The CLI profile does not install a desktop connector.

Restart the client, trust the local binary if prompted, and check for
`action_firewall`. For example, use `codex mcp list`, `claude mcp get action_firewall`,
`agent mcp list-tools action_firewall`, `agy mcp list`, `codebuddy mcp get action_firewall`
or `opencode mcp list`. A saved entry alone does not prove the client can call a tool.

### Verify a request

Use the **local demo only**. Ask the client to call `execute_sql` once through
`action_firewall` with these arguments.

```json
{
  "target_id": "staging_orders_db",
  "arguments": {"sql": "UPDATE orders SET status = 'archived' WHERE id = 42"}
}
```

Expect `SUCCEEDED` and `executed: true` on a fresh demo. To try approval, change
the target to `prod_orders_db` and use
`UPDATE orders SET status = 'reconciled' WHERE batch_id = 99`.
The response should be `PENDING_APPROVAL` with `executed: false`. Ask the client
to call `get_action_status` with the returned `action_id`. In the
[local Inbox](http://127.0.0.1:8080/inbox), choose Bob in the demo company to review
Alice's request. Check the same ID again after approval.

The client launches `action-firewall mcp stdio --demo` over pipes. It uses
Alice's synthetic identity in the demo company even when `AF_CALLER_TOKEN` is set.
For a different demo port, add `--url http://127.0.0.1:18090/mcp` to the
configuration command and start `demo --addr 127.0.0.1:18090`. The browser
WASM demo has no external listener. Closing the local demo discards its data.

## Team gateway

Get a caller token from your gateway administrator. Set `AF_CALLER_TOKEN` in
the environment that launches your client, without a `Bearer` prefix. In bash
or zsh you can read it without putting it in shell history.

```sh
read -rs AF_CALLER_TOKEN && export AF_CALLER_TOKEN
action-firewall mcp configure codex --url https://af.example.com/mcp --apply
```

Replace the URL and client name. The URL must point directly to `/mcp`.
Non-loopback connections require HTTPS. Redirects, embedded credentials,
query strings and fragments are refused. The bridge exits if the caller
token is missing. Keep console reviewer credentials separate.

The client runs `action-firewall mcp stdio --url https://af.example.com/mcp`.
Only JSON-RPC messages go to stdout. The configuration contains the executable
path and arguments plus an environment variable reference where needed. Do
not copy secrets into prompts, command arguments or project files. Desktop
apps may have a different environment from your shell.

## Change or remove an entry

Run the same configuration command with `--remove --apply` before moving the
binary, changing endpoints or uninstalling. For example:

```sh
action-firewall mcp configure codex --demo --remove --apply
```

Applying the same entry again does nothing. A different `action_firewall` entry,
invalid settings or a symlinked file stop the update. If your client rewrites
the entry, review it in the client's settings before removing it manually.

## Direct HTTP

For the local **Demo Company** only, use `http://127.0.0.1:8080/mcp` and the
public synthetic caller value `company-demo-eng-caller-alice-0123`. This is
Alice's demo identity, also used by `mcp stdio --demo`. Older demos with
separate workspaces use `demo-eng-caller-alice-0123` for Engineering. Those
credentials remain scoped to their original workspace. Keep these public
values out of production configurations.

A client with native Streamable HTTP support can connect directly to
`https://af.example.com/mcp` with an `Authorization: Bearer …` header. Use
your client's secret store or environment variable support. See the
[per-client HTTP examples](https://insight-into.life/#connect).
Choose one transport per server name.

## Connect an existing MCP Server (v1.8.0)

If you already run an MCP Server (local `stdio` or a trusted preconfigured
`Streamable HTTP` endpoint), you can attach specific tools through Action
Firewall without replacing your coding client:

1. **Discover statically (zero process spawns, zero secrets printed)**:
   ```sh
   action-firewall mcp discover cursor
   ```
   Supported clients: `codex`, `claude-code`, `cursor`, `antigravity`,
   `workbuddy`, `opencode`.
2. **Explicitly probe advertised tools and pin contracts**:
   ```sh
   action-firewall mcp discover cursor --probe ledger
   ```
3. **Static preview (zero spawns) and optional active probe**:
   ```sh
   # Static preview (never launches processes or contacts the server):
   action-firewall mcp plan cursor --server ledger --tool ledger_write=notify

   # Explicit active probe to inspect tools and pin contract_sha256:
   action-firewall mcp plan cursor --server ledger --tool ledger_write=notify --probe
   ```
   The static preview lists target details (with secrets redacted), requested
   tools/modes, reminder behavior (`notify` enables a built-in
   connection-scoped local in-app reminder for that tool — toggle it in that
   connection's tool mode without creating editable global rules or enabling
   desktop/external alerts), honest coverage
   warnings, a redacted config snippet, and the exact undo command. Adding
   `--probe` (or running `connect --apply`) explicitly connects to verify live
   tools, pin canonical schema/capability SHA-256 digests, and report
   unsupported capabilities (`resources`, `prompts`, `logging`, `completions`).
   Servers with inline secret CLI arguments, embedded URL credentials/query
   parameters, or literal inline HTTP headers are refused before any file write
   so plaintext secrets are never copied (non-secret `${env:...}` header
   references are preserved losslessly on attach and detach).
4. **Attach after confirmation** (choose Path A or Path B; detach an existing managed entry before re-attaching it in another mode):
   ```sh
   # Path A — Personal observation / binding-scoped reminder / local deny:
   action-firewall mcp connect cursor --server ledger --tool ledger_write=notify --apply

   # Path B — Controlled execution through a running Action Firewall gateway
   # (detach first if already attached above; bundle.yaml requires pinned mcp_tool_contract_sha256):
   action-firewall mcp connect cursor --server ledger \
     --tool ledger_write=controlled \
     --gateway-url https://af.example.com/mcp \
     --apply
   ```
5. **Diagnose, disable, or cleanly undo**:
   ```sh
   action-firewall mcp status
   action-firewall mcp detach cursor --server ledger --apply
   ```
   When using a custom `--data-dir`, preview output, console hints, and API
   responses include the exact `--data-dir` flag for copy-pasteable rollback.
   Disabling a binding in the local console pauses proxy forwarding immediately
   (blocking active sessions and passthrough tools) and retains recovery
   metadata even if the client config file is temporarily unreadable, so
   `mcp detach --apply` always restores the original client config cleanly.

### Moving one tool to controlled execution

First [review the intended rule](workspaces.md) on the registered gateway
action. A team bookmark does not change the MCP route. Check `mcp status`,
`mcp discover CLIENT` and `hooks status --client CLIENT --project .` (for
supported hooks). Look for other aliases, unmanaged server entries and old
project hooks reporting the same tool. These checks cover known profiles only.
The gateway cannot establish that another client lacks direct credentials.

Close clients and drain writes first. Restrict the downstream so only the
reviewed gateway can write. Pause duplicate collection; preview any changes
before applying them. Replace the selected binding and verify the pinned tool
and query contracts, reviewer, result lookup and status before reopening the
client. Do not submit both a direct and a controlled call to compare results.
If coverage is unclear, keep writes paused. `detach` restores a former entry;
it does not revoke downstream access. To undo the change, first disable the
controlled path and reconcile outstanding results, then review what `detach`
would restore. Never restore an obsolete credential or silently enable direct
access. Hook and proxy records with only a possible duplicate hint remain
distinct observations, not proof of multiple business effects.

### Transport & capability compatibility

| Upstream MCP Server | Personal observe / remind / local deny (`mcp proxy`) | Controlled gateway + worker execution (`protocol: mcp/v1`) |
| --- | --- | --- |
| Local `stdio` MCP Server | Supported (sanitized env, no shell concat, contract drift lock) | Not executed by remote enterprise workers (expose as trusted Streamable HTTP MCP Server for controlled execution) |
| Trusted `Streamable HTTP` MCP Server | Supported (HTTPS required for non-loopback, no redirects, isolated downstream token) | Supported (gateway + MySQL + worker + `MaxRetries: -1` + optional read-only `mcp_query_tool` for `UNKNOWN` reconciliation) |

See [examples/mcp-controlled-demo/README.md](../examples/mcp-controlled-demo/README.md)
for a self-contained zero-account walkthrough demonstrating record-only,
notify-and-continue, pause-for-approval, and direct-deny on the same write tool.

### Controlled query contract

Starting with v2.0.0, an `mcp/v1` bundle that sets `executor.mcp_query_tool`
must also set `executor.mcp_query_tool_contract_sha256`. Keep the write
tool's `mcp_tool_contract_sha256` separate. Before attaching the proxy,
inspect the **actual downstream** from a trusted client configuration:

```sh
action-firewall mcp discover cursor --probe ledger --json
```

Review the query tool's name, purpose, input schema and permissions against
the downstream implementation. Check `probe.tools[]` for its `contract_sha256`
and `read_only_hint: true`. Do not automatically accept a changed digest:
annotations are assertions by the server, not a substitute for read-only
permissions. Use the reviewed 64-character lowercase digest in the bundle.
Validate the bundle with `action-firewall bundle check YOUR_ACTIONS_DIR`.

Before each reconciliation the worker checks the live contract on the same
MCP session. A missing tool, contract drift, a missing read-only declaration
or an explicit destructive hint leaves the result unresolved without calling
the tool. Remove both query fields to use manual evidence only.

The HTTP probe, gateway client and worker connect directly without using
environment proxy settings. They validate all resolved addresses before
connecting and enforce the loopback boundary. Link-local addresses, shared
address space (`100.64.0.0/10`) and the IPv6 metadata endpoint
`fd00:ec2::254` are blocked, including when returned alongside an otherwise
permitted address. For an overlay network using the shared range, use a
trusted HTTPS endpoint outside that range.

## Integration test

```sh
go test -count=1 -v -run '^TestMCPConfiguredStdio$' ./cmd/action-firewall
```

This test builds the CLI and launches the command from each generated profile.
The Go MCP client checks tool discovery, allowed, pending and rejected requests,
then compares status calls with the shared gateway's stored records. It runs
without an AI account and does not launch the six native clients.
