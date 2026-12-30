# Connecting Existing MCP Servers (v1.8.0)

Use this flow when the user already has a working MCP Server (local `stdio` or a trusted preconfigured `Streamable HTTP` endpoint) and wants Action Firewall to observe, remind, locally deny, or enforce gateway approval on specific tools.

## Two distinct paths

1. **Personal observation (`observe`, `notify`, `deny`)**:
   - Runs locally via `action-firewall mcp proxy` on the user's machine.
   - Records structured metadata in the private local store (`evidence_tier = mcp_proxy`, distinct from Hook `client_reported`).
   - `deny` blocks locally before forwarding (0 downstream calls).
   - Never claim enterprise approval or execution guarantees in personal-only mode.
2. **Controlled execution (`controlled`)**:
   - Routes selected tools to an Action Firewall gateway `/mcp` using `AF_CALLER_TOKEN` (never forwarded upstream).
   - Requires a deployed action bundle (`protocol: mcp/v1`) pointing to a trusted Streamable HTTP downstream MCP Server (`mcp_tool`, optional read-only `mcp_query_tool`, isolated `mcp_token_env`).
   - Local stdio servers on a developer's laptop cannot be spawned by a remote enterprise worker; explain this boundary honestly.

## Safe step-by-step workflow

1. **Static discovery (zero spawns, zero secret display)**:
   ```sh
   action-firewall mcp discover <client>
   ```
   Supported clients: `codex`, `claude-code`, `cursor`, `antigravity`, `workbuddy`, `opencode`.
2. **Static preview BEFORE any process spawn or network probe**:
   ```sh
   action-firewall mcp plan <client> --server <server> --tool <tool>=observe
   ```
   Review redacted target details, requested tools/modes, coverage warnings, and undo command.
3. **Explicit tool probe (only after confirming which server to inspect)**:
   ```sh
   action-firewall mcp plan <client> --server <server> --tool <tool>=observe --probe
   ```
   Inspect negotiated protocol version, pinned `contract_sha256` digests, and unsupported server capabilities (`resources`, `prompts`, `logging`).
4. **Apply after explicit user confirmation** (detach first before switching an already-wrapped server between personal and controlled modes):
   ```sh
   action-firewall mcp connect <client> --server <server> --tool <tool>=notify --apply
   ```
   Choosing `notify` enables binding-scoped local in-app reminders strictly for that connection and tool (never affecting unrelated bindings or user-maintained rules; desktop/external alerts stay off).
   For controlled execution through a running gateway (`bundle.yaml` MUST pin `executor.mcp_tool_contract_sha256`; local `mcp connect` only records the client attachment):
   ```sh
   action-firewall mcp connect <client> --server <server> \
     --tool <tool>=controlled --gateway-url https://af.example.com/mcp --apply
   ```
5. **Diagnose or undo cleanly**:
   ```sh
   action-firewall mcp status
   action-firewall mcp detach <client> --server <server> --apply
   ```
   When `--data-dir` is non-default, follow the exact printed detach command including `--data-dir`. In the console, disabling an active proxy binding immediately blocks new calls (including passthrough tools on open sessions) and preserves recovery metadata even if the config file is temporarily unreadable.

## Privacy and safety boundaries

- Never copy inline secrets from client configs into prompts, diffs, backups, or `state.json`.
- If a tool's schema or capability digest changes (`RequiresReconfirm`), require re-confirmation before re-enabling invocation.
- Always surface honest coverage notices when a direct server entry, unmanaged inline credentials, or co-enabled Hooks remain active.
