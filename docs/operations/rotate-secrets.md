# Rotating secrets

How to replace a secret of the gateway while it runs, without executing an action twice and
without refusing a good one. The order of the steps matters, and it is not the same for every
secret. The rules behind it are in
[ADR 0001, section 11](../adr/0001-upgrade-to-v1.md#rotation-of-secrets).

| Secret | Protects | Order |
| --- | --- | --- |
| [`ACTION_FIREWALL_IDEMPOTENCY_SECRET`](#the-idempotency-secret) | an action from being executed twice | all processes get both, `rekey-slots`, the old one goes |
| [`ACTION_FIREWALL_APPROVAL_SECRET`](#the-approval-secret) | the approval links in webhooks | all processes learn the new one, then sign with it, the old one goes |
| [`ACTION_FIREWALL_CREDENTIAL_SECRET`](#the-credential-secret) | your services from requests that no gateway has sent | the services first, then the gateway, the old one goes |
| [`executor.secret_env` of a bundle](#a-secret-of-its-own-for-one-tool) | the same, for one tool | the same, for one service |
| [`ACTION_FIREWALL_WEBHOOK_SECRET`](#the-webhook-secret) | your webhook receivers from forged messages | the receivers first, then the gateway, the old one goes |

Every variable has a second one with the ending `_PREVIOUS`. It is set only during a rotation.

## Before you start

1. **Every process runs v0.6 or later.** Ask each one, workers too:

   ```sh
   curl -s http://127.0.0.1:8080/readyz
   # {"status":"ready","version":"0.6.0"}
   ```

2. **Know which secrets are in use.** Every process logs their key ids when it starts, the
   current one of each kind first. An id says nothing about the secret:

   ```text
   INFO action-firewall uses these secrets, the current one of each kind first key_ids="map[approval:[2a6a667756813be2] credential:[66e9637a86c7cf06] idempotency:[6d5dddb9bde76927]]"
   ```

   This prints the id of a secret in the variable `SECRET`, for example to compare it with
   that of a service:

   ```sh
   python3 -c 'import hashlib, hmac, os; print(hmac.new(os.environ["SECRET"].encode(), b"action-firewall/key-id/v1", hashlib.sha256).hexdigest()[:16])'
   ```

3. **Make the new secret.** At least 32 bytes, different from all others:

   ```sh
   openssl rand -hex 32
   ```

4. **Finish one rotation before the next one of the same secret.** A process knows two secrets,
   not three.
5. **Keep the old secret** in your vault until the last check of the procedure has passed.

"Restart all processes" below means one after the other, each when the one before is ready.
API and workers need the same settings.

## The idempotency secret

It gives an action its idempotency key, and the key is what a repeated submission is
recognized by. A process with only the old secret and one with only the new secret derive
different keys, so together they could execute the same action twice. **At no moment may two
such processes run side by side.** The steps below make sure of that.

1. Set both variables for all processes, but do not restart one of them yet:

   ```sh
   ACTION_FIREWALL_IDEMPOTENCY_SECRET=<new>
   ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS=<old>
   ```

2. Restart all processes. Those with both secrets and those with only the old one protect each
   other, so this may take as long as you like.

   *Check:* every process has logged `idempotency:[<new id> <old id>]`, and no process from
   before is left. Look at the workers and at jobs that start the gateway from time to time.

3. Convert what is stored, once, with the settings and files of `serve`. It may run next to
   the processes, be interrupted and be repeated:

   ```sh
   action-firewall secrets rekey-slots
   ```

   *Check:* the exit code is 0. The last line of the output counts, for example

   ```text
   14 slots converted, 0 needed nothing, 0 taken by another action meanwhile, 0 without a key, 0 conflicts
   ```

   If the exit code is 1, keep both secrets and see [below](#if-slots-are-left). If it is 2,
   the command did not finish. The message says why; run it again.

4. Remove `ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS` for all processes and restart them.

   *Check:* every process has logged `idempotency:[<new id>]`. Submit an action again that was
   executed before the rotation: the answer has `"replayed": true` and the old `action_id`.

If you do step 4 too early, nothing bad happens: `serve` finds slots of an unknown secret and
refuses to start.

```text
idempotency slots of an unknown secret: key ids 6d5dddb9bde76927: actions that hold them could be executed twice. Set ACTION_FIREWALL_IDEMPOTENCY_SECRET_PREVIOUS to the secret with this id and run action-firewall secrets rekey-slots before it is removed, or accept that with ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS=true
```

**Going back.** After step 2 there are actions that only the new secret finds, so do not
simply return to the old settings. Swap the two values and do steps 2 to 4 again: the old
secret is then the new one. During step 4 you can set the previous secret again at any time.

### If slots are left

`rekey-slots` names each action that it could not convert:

| Output | Meaning | What to do |
| --- | --- | --- |
| `NO_KEY` | The key of the action cannot be derived any more. Its tool is not installed here, or `idempotency` in its definition was changed | Run the command with the files that the action was submitted with, or keep both secrets until the action does not block any more. Next time, change `idempotency` only after a rotation |
| `CONFLICT` | Two actions are the same, one under each secret: at some moment a process with only the old and one with only the new secret were running | Look at both in the Audit Explorer. If both were executed, the effect has happened twice |
| `there are slots of secrets that are not set here` | An earlier rotation was not finished | Finish it first, with the secret of that key id as the previous one |

As long as you keep both secrets, everything is protected. If you drop the previous one all
the same, `serve` starts only with `ACTION_FIREWALL_ALLOW_ORPHANED_SLOTS=true`, and the
actions that are left can be executed again if somebody submits them again.

This query shows where you are. Only the new key id should be left. `NULL` stands for
actions from before v0.6, which `rekey-slots` converts too:

```sql
SELECT key_id, COUNT(*) FROM idempotency_slots WHERE current_action_id IS NOT NULL GROUP BY key_id;
```

## The approval secret

It signs the approval tokens in the approval webhook. Approving in the console does not depend
on it: without a webhook only steps 2 and 3 are needed.

1. Let all processes learn the new secret first, while they go on signing with the old one:

   ```sh
   ACTION_FIREWALL_APPROVAL_SECRET=<old>
   ACTION_FIREWALL_APPROVAL_SECRET_PREVIOUS=<new>
   ```

   Restart all processes. *Check:* each has logged `approval:[<old id> <new id>]`.

2. Swap the values and restart all processes:

   ```sh
   ACTION_FIREWALL_APPROVAL_SECRET=<new>
   ACTION_FIREWALL_APPROVAL_SECRET_PREVIOUS=<old>
   ```

   *Check:* each has logged `approval:[<new id> <old id>]`.

3. Wait until the tokens that were signed with the old secret have expired. That is the longest
   `approval.ttl` of your tools after the last restart of step 2, 30 minutes if none is set.
   Then remove `ACTION_FIREWALL_APPROVAL_SECRET_PREVIOUS` and restart all processes.

   *Check:* each has logged `approval:[<new id>]`.

If a token is refused all the same, the answer is `400 invalid_approval_token`. Nothing is lost:
the action still waits, and its approver can decide it in the console. The timeline of the action
shows the refused token. This line in the log means that the process does not know the secret:

```text
WARN action-firewall refused an approval token; check that all processes know the secret with this key id tenant_id=shop action_id=act_… error="invalid approval token: unknown key id \"2a6a667756813be2\""
```

**Going back** is possible after every step: return to the settings of the step before.

## The credential secret

It signs the bearer token of every request to your services, for all tools without
`executor.secret_env`. The gateway only signs and the services only check, so the services
come first. `ACTION_FIREWALL_CREDENTIAL_SECRET_PREVIOUS` changes nothing in the gateway. It is
for services that share its settings, such as the demo backend.

1. Give **every** service that checks credentials both secrets. It finds the right one by the
   header `X-AF-Key-Id`, see [the credential](../action-bundles.md#the-credential).

   *Check:* actions are executed as before, now by services that know two secrets.

2. Set `ACTION_FIREWALL_CREDENTIAL_SECRET=<new>` for all processes of the gateway and restart
   them.

   *Check:* each has logged `credential:[<new id>]`, and an action that you submit ends in
   `SUCCEEDED`. This line in the log of a worker means that a service does not know the new
   secret:

   ```text
   WARN action-firewall: a downstream answered HTTP 401; check that it knows the secret with this key id tenant_id=shop action_id=act_… key_id=…
   ```

3. Wait until the last credential with the old secret has expired:
   `ACTION_FIREWALL_CREDENTIAL_TTL`, 1 minute by default, plus 30 seconds after the last old
   worker has stopped. Then remove the old secret from the services.

   *Check:* another action ends in `SUCCEEDED`.

**Going back** before step 3: give the gateway the old secret again. The services know both.

**In the wrong order** nothing is executed twice. The service answers 401, the action ends in
`FAILED` with `DOWNSTREAM_REJECTED`, and it can be submitted again. An action that is `UNKNOWN`
stays so, because the service refuses the query as well. The gateway asks at most 10 times;
after that a person has to resolve it.

## A secret of its own for one tool

A service that checks credentials knows the secret, so it could sign requests to every other
service that trusts the same one. `executor.secret_env` in `bundle.yaml` gives a tool its own.

**To introduce it** for a tool that is in use:

1. Give the service both: the new secret of its own as the current one, the shared secret as
   the previous one. *Check:* its actions are executed as before.
2. Set the new variable for all processes of the gateway, add the key to the bundle, and check
   the bundle:

   ```yaml
   executor:
     secret_env: VOUCHER_CREDENTIAL_SECRET
   ```

   ```console
   $ action-firewall bundle check actions
   ok: send_voucher 1 in actions/send_voucher/bundle.yaml (exec/v2, facts/v2, credential key 651f4e6980f597ca; rules: 4, limits: 1, policy: v2-…)
   ```

   The key id is that of the new secret. Restart all processes. *Check:* each has logged
   `credential of send_voucher:[<new id>]`, and an action of the tool ends in `SUCCEEDED`. The key
   is not part of the policy version, so nothing that waits is evaluated again.
3. Wait as in step 3 [above](#the-credential-secret), then remove the shared secret from the
   service. *Check:* another action ends in `SUCCEEDED`.

**To replace it later,** follow the [credential secret](#the-credential-secret) with the variable
of the bundle, here `VOUCHER_CREDENTIAL_SECRET`. Only this one service and this one tool are
concerned.

**Going back** before step 3: remove `secret_env` from the bundle and restart all processes.

## The webhook secret

It signs approval and result webhooks. Here the order matters most: a receiver that answers
401 or another 4xx, except 408, 425 and 429, has refused the message for good. **It is not sent
again.**

1. Give every receiver both secrets. This is a complete check in Python. A Go program can do the
   same as `VerifyWith` in [`internal/webhook`](../../internal/webhook/webhook.go):

   ```python
   import hashlib, hmac, json, time

   def key_id(secret):
       return hmac.new(secret, b"action-firewall/key-id/v1", hashlib.sha256).hexdigest()[:16]

   def event_id(headers, body, secrets):
       """The id of a genuine message, by which duplicates are dropped, otherwise None."""
       secret = {key_id(s): s for s in secrets}.get(headers.get("X-AF-Key-Id"))
       if secret is None:
           return None
       sent = headers.get("X-AF-Timestamp", "")
       want = "v1=" + hmac.new(secret, sent.encode() + b"." + body, hashlib.sha256).hexdigest()
       if not hmac.compare_digest(want.encode(), headers.get("X-AF-Signature", "").encode()):
           return None
       if abs(time.time() - int(sent)) > 300:
           return None
       found = json.loads(body).get("event_id")
       return found if found == headers.get("X-AF-Event-Id") else None
   ```

   *Check:* messages arrive as before.

2. Set `ACTION_FIREWALL_WEBHOOK_SECRET=<new>` for all processes of the gateway and restart them.

   *Check:* each has logged `webhook:[<new id>]`, and no message has died since. This query should
   find nothing new:

   ```sql
   SELECT kind, action_id, dead_at, last_error FROM outbox_events WHERE dead_at IS NOT NULL ORDER BY dead_at DESC LIMIT 20;
   ```

3. A message is signed when it is sent, so nothing with the old secret is on its way once the
   last old process has stopped. Remove the old secret from the receivers.

   *Check:* the next message arrives.

**Going back** before step 3: give the gateway the old secret again.

Each message that dies leaves a line in the log of a worker, with `reason=http_status_401` if the
receiver does not know the secret:

```text
WARN action-firewall gives up a message that its receiver has not accepted kind=result tenant_id=shop action_id=act_… attempts=1 reason=http_status_401 key_id=…
```

If a message has died, its receiver can still learn what happened: the action itself is not
affected. Read it with `GET /v2/actions/{id}` or in the console.

## If somebody else knows a secret

Then every minute with the old secret counts, and a short disturbance is the smaller evil.

- **Approval secret:** set only the new one, without `_PREVIOUS`, and restart all processes at once.
  Links in webhooks from before stop working. Approvers decide in the console. Whoever has the
  secret still needs the token of an approver to use a forged link.
- **Credential secret:** give the services only the new one, then the gateway. In between, actions end
  in `FAILED` with `DOWNSTREAM_REJECTED` and can be submitted again. Stop the workers first if you
  do not want that: permitted actions then wait, up to `ACTION_FIREWALL_EXECUTION_WINDOW`.
- **Webhook secret:** the receivers get only the new one. What the gateway sends before it has the
  new secret too is lost.
- **Idempotency secret:** there is no short way. Follow the procedure. With this secret alone nobody can
  submit, approve or execute anything.

## Tokens

The bearer tokens of callers and approvers need no order at all. Add the new token to
`ACTION_FIREWALL_CALLER_TOKENS` or `ACTION_FIREWALL_APPROVER_TOKENS` next to the old one, with the same
identity, and restart. When everybody uses the new one, remove the old one and restart again.
