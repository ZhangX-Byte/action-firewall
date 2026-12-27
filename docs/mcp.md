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
[per-client HTTP examples](https://zhangx-byte.github.io/action-firewall/#connect).
Choose one transport per server name.

## Integration test

```sh
go test -count=1 -v -run '^TestMCPConfiguredStdio$' ./cmd/action-firewall
```

This test builds the CLI and launches the command from each generated profile.
The Go MCP client checks tool discovery, allowed, pending and rejected requests,
then compares status calls with the shared gateway's stored records. It runs
without an AI account and does not launch the six native clients.
