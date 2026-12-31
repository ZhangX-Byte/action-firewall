# Personal activity and team review

| Goal | Minimum setup | What to check |
| --- | --- | --- |
| See an edit on this computer | Binary with the console, one selected project hook or an existing MCP server | A local record with a source and project. A hook reports what the client observed. |
| Check one commit | Offline: pinned CLI, Python 3 and trustworthy, current CI facts. Online: a team gateway, MySQL, a registered check and a trusted provider/executor | The check covers the exact revision. The repository still performs the merge. |
| Approve a voucher | A deployed action, business facts, an executor with receipts, and two eligible people | The business ledger and the gateway agree on the same action. |
| Run across departments | Consistent API/worker configuration, separate caller and reviewer identities, protected downstream, backups and independent anchors | Tenant access, review history, rollout scope, query results and verification of the audit chain. OIDC and external notifications are optional. |

See the [license and deployment matrix](../COMMERCIAL.md) before operating a shared installation.

## Start on one machine

Install the matching binary for your platform. The [Skill](skill.md) is optional.
From the intended project, preview the [file hook](local-hooks.md) before
installing it. For an existing MCP server, use the [MCP workflow](mcp.md)
instead. No team URL or account is needed.

```sh
action-firewall hooks plan --client claude-code --project . --tools file
action-firewall hooks install --client claude-code --project . --tools file --confirm DIGEST
action-firewall local
```

Use the digest from the plan and the one-time URL printed by `local`. Start a
new client session, make a permitted edit, then open **Activity records**.
Check the source, project, tool and reported outcome. Select **Create reminder
for similar**, choose a condition, preview matches, then save the reminder.
It applies locally to subsequent events. Reopen the same data directory after
a restart. A local plan alone does not enable collection. An MCP listing does
not prove that a particular tool call passed through the gateway.

To add a team sign-in link, stop `local` and restart it with one or more
operator-selected origins (up to 16):

```sh
action-firewall local --team https://review.example.org
```

Only HTTPS origins, or numeric HTTP loopback origins for testing, are accepted.
Use different hosts: cookies are not isolated by port. For a local team server
on `127.0.0.1`, start the personal console on `--addr '[::1]:8787'` if IPv6 is
available. The bookmark is shown only after unlocking. No background connection
is made. Pick the team from the personal header and sign in on that origin with
OIDC or a console token. Check the tenant and account before continuing.
The WASM demo and personal console cannot accept production handoffs.

## Hand off one action

1. On a personal record or reminder, choose **Prepare for team review**. Remove
   unwanted items. Review the **entire file** before saving. The file contains
   only a format marker, requested behaviors, condition categories and an optional
   notification preference. No source action identifier, rule text, literals,
   history, command, machine path, person, destination, session or grant travels.
2. On the **team** console, open **Actions** and select an existing action. Check
   the connection mode, last request, policy version, required facts and whether
   results can be queried. No request yet means no evidence. A receipt-only gate
   leaves execution to the caller. A configured executor alone proves neither
   a successful write nor the absence of direct routes.
3. Choose **Review a personal configuration** and select the file. The browser
   reads it locally. Choose one item. A record-only entry needs no rule. Set a
   fresh comparison using available fields, and choose a team route or eligible
   member for approval. Only verified numeric or boolean facts may grant an
   allowance. Types come from up to ten recent requests in this workspace for
   this action. Only the current policy or the reviewed baseline of an active
   release with a matching action definition can supply evidence. Conflicting
   types are omitted. No matching field, reviewer or channel? Leave it unconfigured.
   A requested external reminder still needs an authorized team channel.
4. Preview the diff and the history comparison. A shared policy affects **all
   workspaces using this action** even if the preview sampled only this tenant.
   Missing or skipped samples are not safety evidence. A viewer cannot save.
   A Watch administrator may preview a reminder here; use the normal Watch
   editor to configure and publish it separately. No preview delivers messages.
5. For a policy, note the `rel_h_…` receipt ID, check the scope and explicitly
   confirm **Save draft and review**. This creates a `DRAFT`, not an activation.
   [Validate, review independently and activate](policy-releases.md) as separate
   operations. The change does not install a connector, transfer an execution
   credential or enable a new client path.

### CLI equivalent for a saved plan

Use the action ID from `inspect`. Replace uppercase placeholders. The first
command only previews. If the second item is the desired approval, select it,
then repeat the exact selection with the **new** confirmation digest:

```sh
action-firewall handoff --dir .action-firewall --action ID --out review.json
action-firewall handoff --dir .action-firewall --action ID --out review.json --items 2
action-firewall handoff --dir .action-firewall --action ID --out review.json --items 2 --confirm DIGEST
action-firewall handoff --file review.json
```

Use a new path in a private directory. The CLI publishes the complete file by
hard link where possible. Otherwise it creates the destination exclusively;
wait for the success response before reading it. An interruption may leave an
incomplete file on those volumes. Choose a new name to retry. Use a private
volume if the filesystem cannot enforce per-file permissions.
An export is a separate file; deleting the original plan does not remove it.
An exported subset is renumbered from 1. A checklist may have at most 129
items and occupy at most 16 KiB. Do not hand-edit it to add personal details.

Set `AF_CONSOLE_URL` and `AF_CONSOLE_TOKEN` outside the conversation using a
trusted environment. Do not use a caller token. For the [voucher sample](../examples/voucher-service/),
if the selected item is `approve`, the **new** `mapping.json` could contain:

```json
{"kind":"approve","source":"arguments","field":"reason","operator":"==","value":"damaged","route":"support_lead"}
```

```sh
action-firewall inspect --online --tool send_voucher
action-firewall plan --online --kind policy --tool send_voucher --handoff review.json --item 1 --file mapping.json
action-firewall apply --online --kind policy --tool send_voucher --handoff review.json --item 1 --file mapping.json --confirm VALUE
action-firewall inspect --online --tool send_voucher --receipt RELEASE_ID
```

Use `apply` only after the user accepts the target and impact. `VALUE` is the
complete confirmation returned for this preview; it expires in ten minutes.
Use `--kind watch` with a watch mapping for preview only. For example,
`{"kind":"watch","source":"all"}` requests an in-app alert for every call.
Omit local rule names and IDs. The CLI never sends the checklist to the server.

### If something changes

- **Uncertain save or `handoff_exists`:** use **Check receipt** or `inspect
  --receipt` first. Verify the gateway, identity, tool, author and state. The
  same target change on the same tenant and policy baseline has one release ID.
  A second user may have created it. Do not automatically resubmit, overwrite,
  or activate it. A missing response is not proof of failure.
- **Conflict or server restart:** inspect current releases before requesting a
  new preview. Previews are single-use, process-local and expire; with multiple
  API replicas keep preview and save on the same instance or preview again.
  A changed activation sequence invalidates the old preview, even after rollback.
- **Offline or access withdrawn:** displayed data may be stale. No production
  change is queued. Sign in again and read the latest server state. The bounded
  local spool is only for local observations.
- **Switch or disconnect:** sign in with another account from the team menu or
  disconnect and return to the personal console. This clears this tab's team
  access and in-memory forms. It cannot revoke a token held elsewhere. For
  account-wide revocation use the [provider](operations/sign-in.md) or remove
  the static token from all replicas and restart them. To remove bookmarks,
  restart `local` without `--team`. This does not delete projects or team data.
- **Undo:** discard a downloaded file using the OS, remove the selected local
  reminder in the personal console, or reject/roll back a team release using
  [policy governance](policy-releases.md). Each is independent. Rollback cannot
  reverse business writes or recall delivered messages.

## Compatibility

| Starting point | Migration and verification | Rollback boundary |
| --- | --- | --- |
| Fresh | No personal schema. For `serve`, initialize an empty MySQL database with SQL from the same archive, then configure identities and bundles. | Preserve database, credentials and receipts once writes begin. |
| v1.6.0 | Keep single-tool files or convert per [ADR 0001](adr/0001-upgrade-to-v1.md). Apply missing migrations including 013. Existing plan version 1 and gateway MCP bridge remain supported. | The same files and current database are the tested downgrade path. Avoid activating new bundle features during evaluation. |
| v1.7–1.8 | Keep local data, hook scope and reviewed client configs. Apply pending migrations. Check the separate [MCP query contract](mcp.md#controlled-query-contract). | Restore compatible files before switching binaries. Never restore direct write access while controlled execution is live. |
| Development snapshot with migration 013 | No additional migration. Update the binary, console, managed Skill and samples together. | Retain the database, keys and compatible policies. Rolling back a binary does not remove saved drafts. |

`v2.0.0` identifies the application. Existing `/v1/actions/submit`, `/v2/actions`,
`/api/v1`, `facts/v2`, `exec/v2`, MCP and the Go import path
`github.com/ZhangX-Byte/action-firewall/sdk` stay unchanged. Pin your compatible
Go module revision. There is no `/v2` Go module; use release archives for the
v2 application and matching migrations.

For `TestUpgradeToWorkspaceConsole`, point `ACTION_FIREWALL_TEST_V16_BINARY`,
`ACTION_FIREWALL_TEST_V16_MIGRATIONS` and the equivalent `V19` pair to those
programs and their own migrations. Use a disposable MySQL instance. Tests cover
unchanged files, a bundle conversion and changed rules (fresh review required).
The unchanged-file path also checks a lost response, recovery by query and
slot reuse after rollback.

## Upgrade and operate

1. Back up MySQL, the matching configuration and keys. Keep [audit anchors](operations/audit-anchors.md)
   outside the gateway and its database. Test the backup. Retain the previous
   binary and files. Record pending approvals, unknowns and active versions.
2. Inspect files with `action-firewall bundle check ACTIONS_DIR`. This checks
   configuration, not connectivity. Follow the [key rotation sequence](operations/rotate-secrets.md)
   separately. Drain traffic, stop old writers, then run
   `action-firewall migrate -migrations ./migrations` once with the new binary
   and matching release SQL. Do not edit applied migrations. The quick installer
   only installs the executable.
3. Start workers before API replicas with identical keys and files. For one
   process use `action-firewall serve --actions-dir ACTIONS_DIR`. For split roles
   add `--role worker` or `--role api`; keep at least one worker. Check `/healthz`
   and `/readyz` on both, run `action-firewall audit verify`, then inspect the
   old pending/unknown IDs and active versions. `inspect --online --tool TOOL`
   checks the registration without performing a business operation.
4. In a separate test installation, exercise [the merge check](../examples/ci-gate/)
   and [the voucher service](../examples/voucher-service/). Check the revision,
   duplicate count, reviewers, receipt, alerts and timeline. For `UNKNOWN`,
   query the original attempt or have an eligible operator record independent
   evidence. A notification failure says nothing about whether a write took
   place. See [delivery troubleshooting](operations/runbook.md#actionfirewallmessagesdead).
5. To roll back, stop traffic and new workers before starting a compatible
   build. Keep current slots, keys and data. If restoring an older snapshot,
   leave writes stopped and follow [After a restore](operations/backup-restore.md#after-a-restore)
   in order: wait out old credentials, verify chains and external anchors,
   reconcile missing results with business ledgers and use the documented
   `ACTION_FIREWALL_ASK_FIRST` procedure where supported. Readiness alone does
   not establish that the restored snapshot contains every effect.

For an isolated Compose trial use a private copy of `.env.example` outside the
checkout, replace all sample credentials and choose a free loopback port:

```sh
docker compose --env-file ../trial.env -p af-trial config --quiet
docker compose --env-file ../trial.env -p af-trial up --build -d --wait
docker compose --env-file ../trial.env -p af-trial ps
docker compose --env-file ../trial.env -p af-trial down
```

This starts **synthetic Demo**. The last command leaves named volumes. For
production disable Demo and use dedicated identities, restricted network
access and trusted integrations. [OIDC](operations/sign-in.md) and Demo are
mutually exclusive. Do not expose the test backend or any credentials.
