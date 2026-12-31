# Set up Action Firewall with your AI assistant

## Ask for a team review

With v2.0, ask: “Show me what I could share from this one action. Keep my
records on this machine.” Choose items, check the complete file and confirm
the export. This step is offline. Only after choosing a gateway and a target
action, ask the Skill to preview the new team conditions. Policy drafts
require a separate confirmation. Watches stop at preview. See the
[CLI, receipt lookup and rollback guide](workspaces.md#hand-off-one-action).

Describe one thing you ask your assistant to do. If you already know which
actions you want to record, which should send an alert and which need a
review, say so in the same message. You can also start with just a name.

> Use the Action Firewall skill. I want to keep a record whenever AI changes
> my schedule. If a change touches a weekend, flag it in the console. Show me
> what you would save.

The assistant can propose one action and one independent alert. It can keep
the action ungrouped, or put related actions in a scenario you name. If the
date is unavailable, the plan records that dependency. You can save the plan
now and make the connection later. No AI account, model key, gateway,
database or developer tools are required by the standalone CLI for local
planning. Your assistant uses its own account and data-handling settings.

## Start from a binary

Use a build that includes `action-firewall init` (v1.6.0 or later).
Run it in a terminal to see installation status and choose one client.
To select a client directly, run `action-firewall init --client codex`.
The CLI copies files embedded in the binary into your user profile.
Open your project in a fresh client session. In Codex, type
`$action-firewall` followed by your request. In Claude Code, use
`/action-firewall`. Other clients can select the skill by name.

| Client argument | User skill directory |
| --- | --- |
| [codex](https://developers.openai.com/codex/skills/) | `~/.agents/skills/action-firewall` |
| [claude-code](https://code.claude.com/docs/en/skills) | `~/.claude/skills/action-firewall` |
| [cursor](https://cursor.com/docs/context/skills) | `~/.cursor/skills/action-firewall` |
| [antigravity](https://antigravity.google/docs/skills/) | `~/.gemini/config/skills/action-firewall` |
| [workbuddy](https://www.workbuddy.cn/docs/cli/skills) (Code CLI) | `~/.codebuddy/skills/action-firewall` |
| [opencode](https://opencode.ai/docs/skills/) | `~/.config/opencode/skills/action-firewall` or the absolute `XDG_CONFIG_HOME` equivalent |

`skill list` checks these directories. “CLI found” means an executable
was on PATH. Discovery and model access depend on the installed client.
Use `skill export DIR` for a custom location. It writes `DIR/action-firewall`.
For a binary outside PATH, give your assistant its trusted absolute path.

```sh
action-firewall skill list
action-firewall skill install codex
action-firewall skill update codex
action-firewall skill remove codex
```

Use `update` after upgrading the binary. The installer preserves unmanaged
folders and stops on local edits. Removing the skill keeps your plans, MCP
settings and gateway configuration. Removing the binary leaves installed skills
in place. Use `skill remove` first if you want to remove both.

## Choose the display language

The installer checks `LC_ALL`, `LC_MESSAGES` and `LANG` in that order. It
uses the first nonempty value, accepts regional forms like `ja_JP.UTF-8`,
and falls back to English. To choose a language directly, use one of these
commands for your client.

| Language | First install | Example request in Codex |
| --- | --- | --- |
| English | `action-firewall init --client codex --lang en` | `$action-firewall Help me decide which AI actions to record.` |
| 中文 | `action-firewall init --client codex --lang zh` | `$action-firewall 帮我梳理哪些 AI 操作需要记录。` |
| 日本語 | `action-firewall init --client codex --lang ja` | `$action-firewall AI のどの操作を記録するか、一緒に整理してください。` |
| 한국어 | `action-firewall init --client codex --lang ko` | `$action-firewall 어떤 AI 작업을 기록할지 함께 정리해 주세요.` |

Each client keeps its own selection across upgrades. To switch an existing
installation, run `action-firewall skill update codex --lang zh`. Use
`--lang auto` to detect the terminal language again. You can also export
a localized copy with `action-firewall skill export DIR --lang ja`.
Start a fresh session to reload the skill.

The CLI prints a localized title, description and starter message. It writes
the description to `SKILL.md` and the UI fields to `agents/openai.yaml`.
Clients choose which fields to show. The skill ID stays `action-firewall`.
The assistant follows the language of your request, even if the installation
uses a different language. Changing the display language leaves saved plans,
tool IDs, existing names and gateway settings untouched.

## Start from a checkout

Open the repository in your client. Codex can use the
[project skill](../.agents/skills/action-firewall/SKILL.md) directly.
[Claude Code](../.claude/skills/action-firewall/SKILL.md) points to the same
instructions. The checkout has a four-language discovery description and
English UI defaults. In a trusted checkout with Go installed you can run
`go run ./cmd/action-firewall inspect` or `go run ./cmd/action-firewall init`.
For use in another project, put a trusted binary on PATH and open that project
before saving its plan.

## What gets saved

The assistant runs `inspect` in the working directory. With no saved plan it
starts at revision 0. `validate` checks the structure and references. `plan`
shows the old and new plans, changes by ID and missing inputs. None of these
commands write a plan. After you confirm, `apply` verifies the preview digest,
checks the saved revision again and writes `.action-firewall/plan.json`.
New plan directories contain their own Git ignore file. Keep plans private.
Use `--dir DIR` consistently if you choose a different location.

To try the CLI directly, put this example in a private file named
`proposal.json` outside your repository.

```json
{
  "version": 1,
  "revision": 0,
  "scenarios": [],
  "actions": [{
    "id": "change_schedule",
    "name": "Change my schedule",
    "record": true,
    "watches": [{
      "id": "weekends",
      "when": "The change affects a Saturday or Sunday",
      "needs": ["Date of the change"]
    }]
  }]
}
```

```sh
action-firewall inspect
action-firewall plan --file proposal.json
# Review the preview, then substitute the confirm value below.
action-firewall apply --file proposal.json --confirm DIGEST
action-firewall inspect
```

Use a complete plan with the latest revision for edits. For automation,
`--file -` reads stdin and `--json` prints compact JSON.
The [format reference](../.agents/skills/action-firewall/references/plans.md)
covers scenarios, decisions and notification channels. Local plans always
report `live: false`. Nothing watches your chat or routes a request as a
result of saving a plan.

## Personal local recording and reminders (v1.7.0)

To see real tool activity reported by Codex or Claude Code in a chosen project
without Docker, MySQL, scenarios, approvers, or Facts, use the [local hooks
reference](../.agents/skills/action-firewall/references/local-hooks.md) and
[Local activity records and reminders](local-hooks.md). The assistant previews
changes with `action-firewall hooks plan`, installs only after confirmation
with `action-firewall hooks install --confirm DIGEST`, and verifies reception
with `action-firewall hooks status` alongside `action-firewall local`.

## Connect existing MCP servers (v1.8.0)

To discover, preview, attach, diagnose, or undo an existing `stdio` or
`Streamable HTTP` MCP Server across all six supported clients, use the
[MCP connect reference](../.agents/skills/action-firewall/references/mcp-connect.md)
and [Connect a coding tool to Action Firewall](mcp.md). Static discovery never
spawns unknown commands or displays secrets, and controlled execution routes
through a real Action Firewall gateway (`protocol: mcp/v1`) rather than faking
approvals locally.

## Connect to an existing gateway

Use [MCP](mcp.md) for business requests. The skill uses the console API for
management. For an authorized session, set `AF_CONSOLE_URL` to your trusted
HTTPS origin and supply `AF_CONSOLE_TOKEN` through a protected environment
outside chat. HTTP is accepted only for a numeric loopback IP. The CLI
refuses redirects and ignores `AF_CALLER_TOKEN`. Keep management credentials
out of model prompts, project files, shell history and MCP client settings.
Run privileged commands yourself in a separate shell if your AI client
should have no access to those credentials.

```sh
action-firewall inspect --online
action-firewall inspect --online --tool TOOL
# Watch admins can also check allowed fields and available channels.
action-firewall inspect --online --tool TOOL --kind watch
```

Confirm the gateway, tenant, identity, mode, visible actions and schemas.
For each change, use `plan --online --kind KIND --file FILE`. For a permitted
write repeat those flags with `apply` and `--confirm DIGEST`. Check the
receipt before retrying. A preview digest ties a change to its inputs and
observed state. The server checks your permissions on every request.

| Kind | Input | Result after confirmation |
| --- | --- | --- |
| `scenario` | Name, description and existing tools as JSON. Include ID and revision on edits. | Saves a grouping immediately. |
| `gate` | A JSON request contract with a required idempotency key. | Creates a default-deny action that can issue a receipt. It has no external executor. |
| `rename` | `--tool TOOL` and JSON with name and revision. | Renames a local gate immediately. |
| `policy` | `--tool TOOL` and a policy document or `--add-rule` with one JSON rule. | Creates an inactive draft. Continue review in the console. |
| `watch` | `--tool TOOL` and a watch document or `--add-rule` with one JSON rule. | Preview only. Review and publish separately in the console. |

For a new rule, `--add-rule` loads the current document and appends the rule
before server validation. A full document replaces the entire candidate set.
Use `--cases FILE` for a replay with approved JSONL samples. Without samples,
a policy preview without `--from-record` validates only and a watch preview uses tenant history.
Check the sample count and errors. Review shared policies for effects on
other tenants. See the [connected reference](../.agents/skills/action-firewall/references/gateway.md)
for input formats, replay and review.

A local plan cannot create a Facts provider, read an arbitrary tool's activity
or grant access. Only actions submitted to a configured gateway can appear in
its history. Connecting a new downstream system requires a reviewed deployment.

### Start from a gateway record

Choose a record and confirm its workspace, tool and the threshold you want.
Use integer thresholds, booleans or an argument's declared enum choices.
Do not copy order numbers, personal data or free-text notes into conditions,
rule names or IDs. String facts are not eligible for this shortcut.
For example, if `update_limit` has an integer `limit` argument and a `finance`
review route, put this change in `change.json`:

```json
{"id":"review-large-limits","kind":"approve","source":"arguments","field":"limit","operator":">=","value":"500","route":"finance"}
```

```sh
action-firewall plan --online --tool update_limit --from-record ACTION_ID --kind policy --file change.json
action-firewall apply --online --tool update_limit --from-record ACTION_ID --kind policy --file change.json --confirm VALUE
```

Use the complete confirmation returned by `plan` only after you review the
scope and history counts. With preview-only permissions no confirmation is
issued. `apply` checks the original confirmation against the identity,
record, proposed change and active policy. It does not replay history or
issue another confirmation. New requests alone do not invalidate the plan;
run `plan` again to include them. The draft is inactive and still requires
formal validation. For an alert, use `--kind watch`, change the JSON `kind` to
`watch`, remove `route` and supply a `name`. Omit `channel` for console-only
alerts. Watch publication is only available through the existing review flow.
Do not combine this option with `--cases` or `--add-rule`. The CLI sends a
structured condition; no raw history, rule document or sample details are
returned to the assistant. Monetary values must use the field's exact stored
integer unit and include the matching three-letter `currency`.
