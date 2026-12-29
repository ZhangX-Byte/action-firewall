# Local observation hooks (personal mode)

Use this path when a personal developer wants to see what AI tools actually did in a chosen project (file edits, terminal calls, or selected MCP tools) and optionally set up local reminders. No Docker, MySQL, OIDC, team workspace, business scenarios, approvers, or Facts are required.

1. Inspect the project first with `action-firewall hooks status --project . --json`. Distinguish clearly between:
   - whether `codex` or `claude-code` is installed and runnable,
   - whether project hooks are already written,
   - whether the configured hook binary path is current, outdated, or missing,
   - whether real events have already been received.
   Report exact capability gaps (for example, Codex `[features] codex_hooks = true` or missing CLI) without modifying global model settings automatically.
2. Choose only the client (`codex` or `claude-code`) and tool categories (`file`, `terminal`, `mcp`, and specific `--mcp-tools` if needed) the user requested. Never register conversation or prompt hooks.
3. Run `action-firewall hooks plan --client CLIENT --project . [--tools ...] [--mcp-tools ...] --json`. This writes nothing. Present:
   - target project path and hook config file (`.claude/settings.local.json` or `.codex/hooks.json`),
   - exact events and tool matchers,
   - private local data directory (`~/.action-firewall/local` unless `--data-dir` is chosen),
   - what is NOT collected (prompts, transcripts, file contents, diffs, raw shell commands, credentials; no upload),
   - exact undo command (`hooks remove`).
4. Only after the user explicitly confirms that preview, run `action-firewall hooks install --client CLIENT --project . [--tools ...] [--mcp-tools ...] --confirm DIGEST --json`. Never overwrite concurrent edits blindly; if `hooks install` reports a conflict, re-run `hooks plan` and show the new preview.
5. Tell the user how to reload their client (start a new session in the project; for Codex also ensure the project is trusted) and how to open the personal console with `action-firewall local`.
6. After the user triggers one real tool call in that project, verify reception with `action-firewall hooks status --client CLIENT --project . --json` (`real_events_received > 0`).
7. Keep observation honest: local hooks report client-reported activity with unverified outcomes. They do not block execution or replace enterprise gateway approvals. To pause or undo at any time, use `action-firewall hooks pause`, `hooks resume`, or `hooks remove`.
