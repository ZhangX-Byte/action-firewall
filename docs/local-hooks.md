# Personal local activity records and reminders

`action-firewall local` gives an individual developer persistent local activity
records and opt-in reminders for **Codex** and **Claude Code** without Docker,
MySQL, OIDC, team accounts, or model API keys.

## Quick start

1. **Preview project hooks** (writes nothing):

```sh
cd /path/to/your-project
action-firewall hooks plan --client claude-code --project .
# Or for Codex:
action-firewall hooks plan --client codex --project .
```

2. **Confirm and install hooks** using the confirmation digest from `plan` (or `--apply`):

```sh
action-firewall hooks install --client claude-code --project . --confirm DIGEST
```

3. **Start the personal local console** (loopback only, foreground):

```sh
action-firewall local
```

Open the one-time browser URL printed in the terminal (`http://127.0.0.1:8787/?local_code=...`).
The one-time code is stripped from the browser URL immediately and exchanged for
an `HttpOnly; SameSite=Strict` loopback session cookie plus an in-memory CSRF token.

4. **Trigger one real tool call** in a fresh Codex or Claude Code session inside
   that project, then verify:

```sh
action-firewall hooks status --client claude-code --project .
```

If `action-firewall local` is stopped while you work, hooks write sanitized
events into a bounded private offline queue (`~/.action-firewall/local/spool/`)
and drain automatically when `action-firewall local` starts again.

5. Open the record, choose **Create reminder for similar**, check the match
   preview and save. Trigger the selected tool again to see the in-app reminder.
   To propose one rule to a team, [export a checklist](workspaces.md#hand-off-one-action).
   Optional `local --team https://review.example.org` adds a sign-in link for
   this run; it does not synchronize your project, records or reminder rules.

## Supported clients and configuration locations

| Client | Default project config | Registered events | Reload / trust steps |
| --- | --- | --- | --- |
| **Claude Code** | `<project>/.claude/settings.local.json` | `PostToolUse`, `PostToolUseFailure`, `PreToolUse` | Start a new Claude Code session in the project (or run `/hooks`). |
| **Codex** | `<project>/.codex/hooks.json` | `PostToolUse`, `PreToolUse` | Trust the project in Codex, enable `[features] codex_hooks = true` in `$CODEX_HOME/config.toml` if required by your Codex version, and start a new session. |

- Only selected tool categories are matched (`--tools file,terminal,mcp`, plus `--mcp-tools NAME,...` for specific MCP servers/tools).
- Conversation, prompt, and session events (`UserPromptSubmit`, `Stop`, `SessionStart`, etc.) are **never** registered.
- Existing hooks, unrelated settings, and hook ordering are preserved. Ownership is tracked per client, project, config file, and install-time entry fingerprint so third-party hooks (even with similar arguments) are never claimed or removed, and manually edited Action Firewall entries are preserved with an explicit conflict notice instead of being silently overwritten. `hooks plan` previews only Action Firewall's managed hook entries and never echoes unrelated keys, secrets, or existing user hook commands. Concurrent user edits between `plan` and `install`/`remove` are detected and refused instead of overwritten.
- Within a given `--data-dir`, each `(project, client)` pair binds to a single active hook configuration file; attempting to install a second `--config` path into the same store is refused with a removal command so authorization status stays unambiguous (use a separate `--data-dir` if you need independent test stores).
- If the `action-firewall` binary is moved, upgraded, or uninstalled, `hooks status` reports `outdated` or `missing` and prints a repair command.
- Only the exact installed terminal invocation is ignored as self-recursion. Searching documentation or running a compound command that mentions `hooks ingest` is still recorded. Older scopes without a command fingerprint keep observations.
- Windows hook installation accepts spaces and Unicode but rejects control characters, shell expansion and redirection characters, embedded double quotes and trailing backslashes in command arguments. Choose a safe directory before installing.
- Client-supplied call IDs are not proof of a shared invocation. Hook and proxy observations remain separate unless a trusted correlation uniquely identifies the same client, server and tool within 60 seconds. Proximity alone can only produce a possible-duplicate hint.

## What is collected and what is never collected

**Saved locally** (inside `~/.action-firewall/local`, `0700` directory, `0600` files):

- Source client (`codex` or `claude-code`), authorized project ID & name, session/call correlation IDs
- Tool name, structured action type (`file_edit`, `file_read`, `terminal`, `mcp`, `tool_call`)
- Project-relative path (from structured path fields, or from Codex `apply_patch` file headers `*** Update/Add/Delete File:` / `*** Move to:` without saving patch bodies or diffs; only paths resolving inside the authorized project are kept, and terminal commands are never guessed to be file edits)
- Client-reported outcome (`reported_ok`, `reported_failed`, `started`, `unknown`), marked explicitly as **Client-reported** and **Outcome unverified**
- Reminder rules, triggered local alerts, retention settings, and drop/error counters

**Never collected, logged, or uploaded**:

- Chat conversations, prompts, transcript files, or clipboard contents
- File contents, patches/diffs, raw shell commands, stdout/stderr, environment variables, or credentials
- Events from projects you did not authorize
- Any automatic upload to a team gateway, cloud service, model, telemetry endpoint, or external notification channel

## Reminders and desktop notifications

In the personal console (`/local/alerts`), you can create local reminder rules
matching real captured fields: project, client source, tool name, action type,
project-relative path (`exact`, `prefix`, or bounded `glob`), and outcome.

- **Preview** is strictly read-only: it matches against stored local records and any pending offline queue entries without mutating files, discarding queued events, or sending notifications. By default, rules match completed outcomes (excluding `started` unless explicitly selected).
- **From a record**: the form starts with that project, source, tool and retained relative path, or the selected MCP connection. Preview counts exclude records outside current authorization and identify missing paths. Cooldown estimates use observation times, not notification receipts. Review the conditions, preview and save. Changing a condition invalidates the preview. Disable or delete the rule to stop future reminders. Retained records and earlier alerts are separate from the rule.
- **MCP reminders** follow the connection and exact tool name, including explicitly confirmed passthrough tools. They cover proxy-only calls and calls linked to a Hook record. A Hook alone cannot establish the connection. Paused or changed tool contracts require resuming or reconfirming the connection. If an older reminder also filters by project or client, clear those filters to cover both kinds of records.
- **Deduplication, mute, and cooldown** prevent duplicate alerts on replayed events.
- **OS desktop notifications** are opt-in (off by default) and strictly local (`osascript` on macOS, `notify-send` on Linux when a desktop session is active). Delivery status is shown explicitly (`delivered`, `unsupported`, `unauthorized`, `disabled`, `failed`, `throttled`). Reminders always stay recorded in the console even when desktop notifications are unavailable.
- Reminders never block, approve, or modify tool execution.

## Storage, corruption protection, pause, delete, and uninstall

- **Persistence & limits**: Checksummed atomic state (`state.json`), per-line SHA-256 event log (`events.jsonl`), transient checksummed write-ahead journals (`commit.wal` for store/scope commits and `hook-tx.wal` for hook install/remove metadata & file digests, containing no third-party config contents), cross-process lock, and bounded offline spool (`spool/`). If a process exits unexpectedly mid-write, read-only previews and offline ingestion pause conservatively until the next mutating command (`hooks install/remove --apply`, `hooks pause/resume`, or `action-firewall local`) recovers cleanly without duplicating hooks or overwriting user edits. Offline spool files are acknowledged only after durable commit succeeds; retention days and exact storage byte limits are enforced automatically on startup, reads, and writes.
- **Corruption safety**: If `state.json` or `events.jsonl` fails integrity verification, `action-firewall local` preserves the original file untouched and reports an error rather than silently wiping data.
- **Pause / resume**: `action-firewall hooks pause [--project . | --all]` and `hooks resume`, or toggle in the console top bar.
- **Deletion**: Deleting one record or clearing records writes bounded tombstones so stale spool entries or replayed events cannot resurrect deleted records.
- **Uninstall hooks**:

```sh
action-firewall hooks remove --client claude-code --project . --apply
action-firewall hooks remove --client codex --project . --apply
```

To delete all stored local records and settings completely, stop `action-firewall local` and remove `~/.action-firewall/local` (or your custom `--data-dir`).

## Security and trust boundary

- `action-firewall local` binds loopback addresses only, rejects non-loopback `Host`, cross-origin `Origin`, and cross-site `Sec-Fetch-Site` requests, requires `HttpOnly; SameSite=Strict` session cookies and CSRF tokens for all mutations, and returns `404` on `/api/v1/demo/*` and `/api/v1/*`.
- On Unix, hooks deliver to a `0600` write-only Unix socket (`ingest.sock`) that exposes no read, rule, or delete endpoints (with automatic fallback to the private `spool/` directory when stopped, sandboxed, or on Windows).
- **Same-OS-user trust boundary**: Personal mode runs under your OS user account. Another local process running as the same OS user could access files in `~/.action-firewall/local` or modify project hook files. Treat personal mode as local observability and reminders, not an enterprise enforcement boundary.

## Verification scope

Automated repository tests for local hooks are categorized into three distinct levels and should not be conflated:

1. **Source & configuration generation tests**: Verify `hooks plan` / `install` / `status` / `remove`, config preservation, conflict detection, and recovery against isolated temporary configuration files.
2. **Synthetic JSON Hook stdin & local binary integration tests**: Feed synthetic Hook JSON payloads to `action-firewall hooks ingest` (both in-process and via real compiled `action-firewall` subprocesses under high concurrency) to verify sanitization, scope enforcement, offline spool / Unix IPC durability, and zero-drop burst handling.
3. **Real client verification**: Requires launching an actual Codex or Claude Code binary with live project hook configuration, triggering a real tool call inside that session, and confirming the resulting event appears in `action-firewall local` / `hooks status`. Automated CI / repository tests do not claim real-client execution without dedicated live client evidence.
