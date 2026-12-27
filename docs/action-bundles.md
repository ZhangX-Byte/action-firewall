# Action bundles

A bundle is a directory with everything the gateway needs for one tool: what the tool
takes, who may use it, the rules, where facts come from and where a permitted action is
sent. This page is the reference for somebody who connects a tool. The decisions behind
it are in [ADR 0001, section 10](adr/0001-upgrade-to-v1.md#10-action-bundles-v05).

- [Example](#example)
- [Loading](#loading)
- [bundle.yaml](#bundleyaml), [definition.yaml](#definitionyaml), [policy.yaml](#policyyaml), [watches.yaml](#watchesyaml)
- [Access](#access)
- [The fact endpoint: facts/v2](#the-fact-endpoint-factsv2)
- [The execution endpoint: exec/v2](#the-execution-endpoint-execv2)
- [Limits](#limits)
- [The SQL gate](#the-sql-gate)
- [Changing a tool that is in use](#changing-a-tool-that-is-in-use)
- [Checklist](#checklist)

## Example

An assistant sends vouchers to customers. Small ones go out at once, larger ones need a
colleague, and nobody gives away more than 1000 a day.

```text
actions/
  send_voucher/
    bundle.yaml
    definition.yaml
    policy.yaml
```

`actions/send_voucher/bundle.yaml`

```yaml
apiVersion: actionfirewall/v1
kind: ActionBundle
definition: definition.yaml
policy: policy.yaml

access:
  tenants: [shop]
  callers: [support-agent]

facts:
  protocol: facts/v2
  endpoint: "http://127.0.0.1:9100/facts"
  token_env: VOUCHER_FACT_TOKEN
  max_age: 30s
  send_arguments: [reason]

executor:
  protocol: exec/v2
  endpoint: "http://127.0.0.1:9100/execute"
  query_endpoint: "http://127.0.0.1:9100/query"
  timeout: 10s
  verifies_credential: true
  secret_env: VOUCHER_CREDENTIAL_SECRET

limits:
  - name: actor_day_amount
    dimension: actor
    window: day
    sum: arguments.amount
    timezone: America/New_York

approval:
  ttl: 2h
```

`actions/send_voucher/definition.yaml`

```yaml
tool:
  name: send_voucher
  version: "1"
description: Send a voucher to a customer after a problem with an order.
target_type: customer
arguments:
  required: [amount, reason]
  properties:
    amount: { type: integer, minimum: 1, maximum: 500 }
    reason: { type: string, enum: [late_delivery, damaged] }
idempotency:
  key_arguments: [amount, reason]
facts:
  requested: [customer_active, reason_confirmed]
```

`actions/send_voucher/policy.yaml`

```yaml
tool:
  name: send_voucher
  version: "1"
policies:
  - id: known-problem
    require: [customer_active, reason_confirmed]
    reason_code: NO_REASON_FOR_VOUCHER
  - id: daily-amount
    condition: usage["actor_day_amount"] + action.arguments["amount"] > 1000
    decision: deny
    reason_code: DAILY_AMOUNT_EXCEEDED
  - id: large-voucher
    condition: action.arguments["amount"] > 100
    decision: approve
    reason_code: LARGE_VOUCHER
    approval_route: support_lead
  - id: small-voucher
    condition: action.arguments["amount"] <= 100
    decision: allow
    reason_code: SMALL_VOUCHER
```

The service behind it, in plain Python. It is complete as far as the protocols go, but it
keeps everything in memory: a real one stores the voucher and the receipt in one
transaction of its database.

`voucher_service.py`

```python
import base64, hashlib, hmac, json, os, threading
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

FACT_TOKEN = os.environ["VOUCHER_FACT_TOKEN"]
# The previous secret is set only while the secret is replaced.
SECRETS = [os.environ["VOUCHER_CREDENTIAL_SECRET"], os.environ.get("VOUCHER_CREDENTIAL_SECRET_PREVIOUS")]
KEYS = {hmac.new(s.encode(), b"action-firewall/key-id/v1", hashlib.sha256).hexdigest()[:16]: s.encode()
        for s in SECRETS if s}
PROBLEMS = {"cust_1": {"late_delivery"}, "cust_2": {"damaged", "late_delivery"}}
RECEIPTS, LOCK = {}, threading.Lock()


def scope_of(headers, purpose, body):
    """The content of a valid credential for exactly this request, otherwise None."""
    secret = KEYS.get(headers.get("X-AF-Key-Id"))
    if secret is None:
        return None
    payload, _, signature = headers.get("Authorization", "").removeprefix("Bearer ").partition(".")
    prefix = b"action-firewall/credential/" + purpose.encode() + b"\0" if purpose else b""
    mac = hmac.new(secret, prefix + payload.encode(), hashlib.sha256).digest()
    if not hmac.compare_digest(base64.urlsafe_b64encode(mac).rstrip(b"="), signature.encode()):
        return None
    scope = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    same = all(scope[k] == body[k] for k in ("tenant_id", "action_id", "attempt_id", "action_hash"))
    if not same or scope.get("purpose", "") != purpose:
        return None
    return scope


def expired(scope):
    return datetime.now(timezone.utc) >= datetime.fromisoformat(scope["exp"])


def facts(headers, body):
    if not hmac.compare_digest(headers.get("Authorization", "").encode(), f"Bearer {FACT_TOKEN}".encode()):
        return 401, {}
    problems = PROBLEMS.get(body["target"]["id"])
    known = {"customer_active": problems is not None,
             "reason_confirmed": body["arguments"]["reason"] in (problems or ())}
    return 200, {**{k: body[k] for k in ("protocol", "action_hash", "tenant_id", "target")},
                 "facts": {name: known[name] for name in body["requested_facts"]},
                 "source_version": "1", "observed_at": datetime.now(timezone.utc).isoformat()}


def execute(headers, body):
    scope = scope_of(headers, "", body)
    if scope is None or scope["tool"] != body["tool"]["name"] or scope["target"] != body["target"]:
        return 401, {"error": "bad credential"}  # the gateway logs the key id then
    key = (body["tenant_id"], body["idempotency_key"])
    with LOCK:
        if key not in RECEIPTS:
            if expired(scope):  # checked when it is applied, not when it arrives
                return 403, {"error": "expired credential"}
            RECEIPTS[key] = {"status": "SUCCEEDED", "voucher": f"V-{len(RECEIPTS) + 1}"}
        return 200, RECEIPTS[key]  # a repeated key gets the original receipt


def query(headers, body):
    scope = scope_of(headers, "query", body)
    if scope is None or expired(scope):
        return 401, {}
    with LOCK:
        receipt = RECEIPTS.get((body["tenant_id"], body["idempotency_key"]))
    return 200, {"protocol": "exec/v2", "idempotency_key": body["idempotency_key"],
                 "result": "APPLIED" if receipt else "NOT_APPLIED", "detail": receipt or {}}


class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        route = {"/facts": facts, "/execute": execute, "/query": query}[self.path]
        status, answer = route(self.headers, body)
        data = json.dumps(answer).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", 9100), Handler).serve_forever()
```

Check the files. This needs no database:

```console
$ action-firewall bundle check actions
note: VOUCHER_CREDENTIAL_SECRET: is not set
note: VOUCHER_FACT_TOKEN is not set
ok: send_voucher 1 in actions/send_voucher/bundle.yaml (exec/v2, facts/v2; rules: 4, limits: 1, policy: v2-…)
```

Then start the service and the gateway with the same `VOUCHER_FACT_TOKEN` and
`VOUCHER_CREDENTIAL_SECRET` (at least 16 and 32 bytes), next to the
[other settings](../.env.example) of the gateway:

```sh
python voucher_service.py &
action-firewall serve --actions-dir actions
```

A caller with the tenant `shop` and the agent `support-agent` now gets

| Submitted | Answer |
| --- | --- |
| 80, `cust_1`, `late_delivery` | `SUCCEEDED` |
| the same again | the first action, with `"replayed": true` |
| 80, `cust_1`, `damaged` | `REJECTED`, `NO_REASON_FOR_VOUCHER` |
| 300, `cust_2`, `damaged` | `PENDING_APPROVAL`, `LARGE_VOUCHER` |

More to copy from: [`examples/actions`](../examples/actions) has a refund with a daily
amount and an SQL tool.

## Loading

`serve --actions-dir DIR` or `ACTION_FIREWALL_ACTIONS_DIR=DIR` loads every
`DIR/*/bundle.yaml`. Then

- there is no other tool. `-definition` or `-policy` on the command line is an error, and
  `ACTION_FIREWALL_DEFINITION_PATH` and `ACTION_FIREWALL_POLICY_PATH` are ignored;
- `ACTION_FIREWALL_FACT_ENDPOINT`, `..._EXEC_ENDPOINT` and `..._QUERY_ENDPOINT` are not
  used (a warning names them). Each bundle has its own;
- API and workers need the same files. Bundles are read once, at the start.

Every mistake in any bundle stops the start. All of them are listed together, with file and
key. Unknown keys and keys without a value are mistakes too, so a list whose entries are
all commented out never counts as "not given". So is a directory that has YAML files but no
`bundle.yaml`, and a `bundle.yaml` that lies directly in `DIR`. Any other directory without
one is ignored with a warning, and names that start with a dot are skipped.

`action-firewall bundle check DIR` does the same without a database, for example in CI. A
token variable that is not set is only a note there, and so is an ignored directory. Look for
one `ok:` line per tool.

A file has at most 64 KiB and is one YAML document. Its paths, also through symbolic
links, must stay inside the bundle directory. A mounted Kubernetes ConfigMap works.

## bundle.yaml

| Key | Type, default | Effect |
| --- | --- | --- |
| `apiVersion` | required | `actionfirewall/v1` |
| `kind` | required | `ActionBundle` |
| `definition`, `policy` | path, required | The two other files, relative to the bundle |
| `access.tenants` | list, required | Tenants that may use the tool, or `["*"]`. See [Access](#access) |
| `access.callers` | list, required | Callers that may use it, or `["*"]` |
| `facts` | map | Required exactly if the definition requests facts |
| `facts.protocol` | required | `facts/v2`, or `facts/v1`, which does not tell the endpoint about the action |
| `facts.endpoint` | URL, required | Absolute `http` or `https` URL without credentials |
| `facts.token_env` | name, required | The environment variable with the bearer token, never the token. Capital letters. At least 16 bytes, no placeholder. A variable `ACTION_FIREWALL_...` is refused, except `ACTION_FIREWALL_FACT_TOKEN` |
| `facts.max_age` | duration, `2m` | Older facts do not count. `1s` to `10m` |
| `facts.send_arguments` | list, empty | Arguments that the endpoint may see. Needs `facts/v2` |
| `executor.protocol` | required | `exec/v2`, or `exec/v1` for a service that cannot be asked about lost answers |
| `executor.endpoint` | URL, required | Where a permitted action is sent |
| `executor.query_endpoint` | URL | Where a lost answer is asked for. Required with `exec/v2`, refused with `exec/v1` |
| `executor.timeout` | duration | For one call. `1s` to `10m`, by default `ACTION_FIREWALL_EXECUTION_TIMEOUT`. `ACTION_FIREWALL_CREDENTIAL_TTL` has to be at least 10s longer, so with its default of `1m` at most `50s` |
| `executor.verifies_credential` | bool, `false` | Your promise that the service applies nothing with an expired credential. Needs `exec/v2`. See [the query](#the-query) |
| `executor.secret_env` | name | The environment variable with the secret that signs the credentials of this tool, never the secret. Capital letters, not `ACTION_FIREWALL_...` and not ending with `_PREVIOUS`. At least 32 bytes, no placeholder, and none of the gateway's own secrets. Without the key, `ACTION_FIREWALL_CREDENTIAL_SECRET` signs. See [the credential](#the-credential) |
| `limits` | list, empty | Up to 16 amounts or counts per hour or day. See [Limits](#limits) |
| `limits[].name` | required | `[a-z][a-z0-9_]{0,63}`. The rules read `usage["name"]`, and at least one rule has to |
| `limits[].dimension` | required | `actor`, `subject`, `target` or `tenant`: whose actions are added up |
| `limits[].window` | required | `hour` or `day` |
| `limits[].sum` | `arguments.<name>` | A required integer argument with a `minimum` of 0 or more and a `maximum` of at most 1000000000000. Without it, every action counts 1 |
| `limits[].timezone` | `UTC` | Where a day begins, as an IANA name such as `Europe/Berlin` |
| `inspect` | map | Reads an SQL argument before the rules. See [The SQL gate](#the-sql-gate) |
| `inspect.kind` | required | `sql/mysql` |
| `inspect.argument` | required | The name of a required string argument |
| `inspect.allow_statements` | list, required | From `SELECT`, `INSERT`, `REPLACE`, `UPDATE`, `DELETE`, `CREATE_TABLE`, `ALTER_TABLE`, `DROP_TABLE`, `TRUNCATE_TABLE`, `CREATE_INDEX`, `DROP_INDEX` |
| `inspect.allow_tables` | list | Exactly as statements write them, `orders` or `shop.orders`. If the key is missing, every table except those of MySQL itself |
| `inspect.allow_functions` | list, empty | In lower case, in addition to the built-in list |
| `approval.ttl` | duration, `30m` | How long an action waits for approval. `1s` to 7 days (`168h`) |
| `approval.escalate_after` | duration | How long an action waits before one reminder is sent. Shorter than the time for approval, and only together with `escalate_notify`. See [Reminders](approvals.md#reminders) |
| `approval.escalate_notify` | list | The channels of `ACTION_FIREWALL_NOTIFY_CHANNELS` that get the reminder |
| `approval.distinct_approvers` | bool, `false` | One person cannot approve two routes of the same action |
| `approval.allow_self_approval` | bool, `false` | Without it nobody approves an own action, whatever the policy says. With it, the policy decides. Both settings also apply to actions that wait already |

## definition.yaml

| Key | Type, default | Effect |
| --- | --- | --- |
| `tool.name` | required | `[a-z][a-z0-9_]{0,63}`, also the name of the MCP tool. `get_action_status` is taken |
| `tool.version` | string, required | Quote it: `"1"` |
| `description` | text | What the model reads in the tool list |
| `target_type` | required | What the action is done to, such as `order`. Another type is refused |
| `arguments.properties` | map, required | 1 to 32 arguments. Others are refused |
| `….type` | required | `string`, `integer`, `number` or `boolean` |
| `….max_length`, `….enum` | | For strings. The length is in bytes |
| `….minimum`, `….maximum` | | For numbers |
| `arguments.required` | list, empty | A rule that reads an optional argument denies the action if it is missing (`EVALUATION_ERROR`) |
| `idempotency.key_arguments` | list, required | Required arguments that make two submissions the same action. It is executed once |
| `idempotency.scope` | `target` | `target`, `actor` or `subject`: also part of what makes it the same |
| `facts.requested` | list, empty | Up to 32 names of facts. The endpoint has to give all of them |
| `counters` | list, empty | Submissions of this tool before this one: `actor_tool_10m`, `actor_tool_1h`, `actor_tool_24h` and the same with `subject_`. The window ends now. Refused submissions count too |
| `approval_ttl` | duration | Same as `approval.ttl`, also `1s` to 7 days. If both are given they have to be equal |

**Do not pass secrets as arguments.** Approvers see the arguments in full, in the console and in the
approval webhook, because that is what they approve. Only an argument whose name says that it is a
secret, such as `api_key`, is hidden, and then nobody can check its value. Let your service look the secret up.

Think twice about `idempotency`. Without the amount among the key arguments, a second refund
of 20 for the same order is a conflict with the first one of 10. With a changing argument
such as a comment among them, a repeated request is a new action and runs again.

## policy.yaml

| Key | Type, default | Effect |
| --- | --- | --- |
| `tool` | required | The same `name` and `version` as in the definition |
| `disallow_self_approval` | bool, `false` | For all approve rules. In a bundle it matters only with `allow_self_approval: true` |
| `policies[]` | list, required | 1 to 64 rules |
| `….id`, `….reason_code` | required | Letters, digits, `_` and `-`. The caller sees the reason |
| `….condition` | CEL | The rule applies if it is true. Exactly one of `condition` and `require` |
| `….require` | list of facts | The rule applies unless all of them are `true`. Without a `decision` it denies |
| `….decision` | | `deny`, `quarantine`, `approve` or `allow` |
| `….approval_route` | route ID | Ask the holders of an existing route |
| `….approval_steps` | list | Ask [specific workspace members](approvals.md#workspace-members) in order. An `approve` rule must use exactly one of `approval_route` and `approval_steps`. Other decisions take neither |
| `….disallow_self_approval` | bool | For one approve rule |
| `….notify` | list | Channels of `ACTION_FIREWALL_NOTIFY_CHANNELS` |

All rules are evaluated and the strictest that applies wins: `deny`, `quarantine`,
`approve`, `allow`. If none applies the action is denied with `NO_MATCHING_RULE`.

The file decides as long as nobody has published rules for the tool in the console. After that
it is ignored, and the log says so. See [Policy releases](policy-releases.md).

Conditions know `&& || ! == != < <= > >= in + -` and brackets, and these values:

| Value | |
| --- | --- |
| `context.tenant_id`, `context.actor.id`, `context.subject.id`, `context.agent.id` | From the token of the caller. `""` if there is no subject or agent |
| `action.tool.name`, `action.tool.version`, `action.target.type`, `action.target.id` | |
| `action.arguments["name"]` | What the model asks for. A whole number such as `499.0` counts as an integer |
| `facts["name"]`, `counters["name"]` | |
| `idempotency_key_seen` | The same action exists already |
| `usage["name"]` | [Limits](#limits). Only with a constant name in brackets |
| `inspect.statement` and others | [The SQL gate](#the-sql-gate) |

Try rules before they are used, on cases with one JSON object per line. `usage` holds the
sums before the action; SQL is parsed for real. The page *Rules* of the console compares a
draft with the running rules on cases that you upload. On the command line, `-bundle` is the
directory of one bundle, and nothing but its files is needed:

```sh
action-firewall eval -bundle actions/send_voucher -input cases.jsonl
action-firewall replay -bundle actions/send_voucher -compare new-policy.yaml -input cases.jsonl
```

The answers are those of the rules. That a bundle without `allow_self_approval: true` forbids
own approval on every route is not shown.

```json
{"case":"over the daily amount","envelope":{"contract_version":"0.1","request_id":"r1","action_id":"a1","trusted_context":{"tenant_id":"shop","actor":{"type":"user","id":"mia"},"agent":{"type":"agent","id":"support-agent"},"nonce":"n1","expires_at":"2030-01-01T00:00:00Z"},"untrusted_action":{"tool":{"name":"send_voucher","version":"1"},"target":{"type":"customer","id":"cust_1"},"arguments":{"amount":80,"reason":"late_delivery"}}},"facts":{"customer_active":true,"reason_confirmed":true},"counters":{},"usage":{"actor_day_amount":950},"idempotency_key_seen":false}
```

## watches.yaml

Add an optional `watches.yaml` next to `bundle.yaml`. Keep `bundle.yaml` unchanged.
The gateway checks each new submission for matches, independently of the decision in
`policy.yaml`. For example, this rule alerts support leads when a voucher of at least 200
mentions an urgent request or a chargeback in the submitted summary. The existing voucher
policy still decides whether the request needs approval. The gateway cannot read IDE chats
or prompts that the client did not submit.

```yaml
apiVersion: actionfirewall/v1
kind: WatchSet
tool:
  name: send_voucher
  version: "1"
watches:
  - id: urgent-goodwill-keyword
    name: Urgent Goodwill Mention
    severity: warning          # info | warning | high | critical
    mandatory: false           # true on disk locks rule across tenant online releases
    fields:
      - action.intent_summary
    match_mode: contains       # contains | word | exact
    keyword_operator: any      # any | all
    keywords:
      - urgent
      - chargeback
    condition: 'action.arguments["amount"] >= 200'
    notify:
      - channel: support-leads
        include_summary: false
```

Configure `support-leads` in `ACTION_FIREWALL_NOTIFY_CHANNELS` on the API and worker.
For a console-only alert, remove `notify`. Rules with severity `info` always require an
empty channel list. A file can contain up to 64 KiB, 64 rules and 512 keywords, with at
most 64 keywords per rule and 128 bytes per keyword.

**Privacy.** A Watch alert omits the summary unless the channel explicitly sets
`"allow_summary": true` and every matching Watch on that channel sets
`include_summary: true`. Only the redacted summary can leave the gateway. Set
`"allow_summary": false` explicitly to also disable summaries for existing decision
notifications, which retain their v1.2 default when the setting is absent.

**Publishing.** Give a tenant administrator `watch_admin` and list the tenant in the
channel's `tenants` to let them publish rules for that channel. In **Policies → Watch
Rules**, replay the draft and acknowledge the findings. A signed report is valid across
replicas for 30 minutes. Replay again if the draft, active policy or Watch baseline changes,
including after a file revert. Watch releases leave pending approvals intact.

**Recovery.** Operators with database access can restore the file rules with
`action-firewall watch use-file -tenant shop send_voucher -reason "restore deployed rules"`.
The activation and audit event commit together. To backfill missing alerts, run
`action-firewall watch reconcile -tenant shop -limit 200` with the same database, secrets,
channel settings and mode as the service. The command scans the latest evaluated events
(default 200, maximum 1000) and queues eligible deliveries for workers. It cannot authorize a
new destination for a past submission. Retain delivery records so clearing old outbox rows
does not cause completed notifications to be queued again.

## Access

A caller is the agent of its token, or the actor if there is no agent. Entries are compared
exactly; there are no patterns, and `"*"` has to stand alone.

For everybody else the tool does not exist: MCP does not list it, and a submission gets the
answer for an unknown tool. The audit log has the event `action.access_denied`. Such an
answer takes a little longer than a real unknown tool, so somebody who measures may find
out that the tool exists.

Access is checked again before the execution. An action whose caller has lost it ends in
`REJECTED` with `ACCESS_REVOKED`. Approvers see the policies of bundles that include their
tenant. If a bundle is for several tenants, they see how many callers it lists, but not which.

## The fact endpoint: facts/v2

If your service is written in Go, the [SDK](sdk.md) does all of this and of the next section.

Facts are what the model must not decide: who owns an order, whether goods came back. The
gateway asks at the submission and again right before the execution.

```http
POST /facts HTTP/1.1
Authorization: Bearer <value of token_env>
Content-Type: application/json

{"protocol":"facts/v2","tenant_id":"shop","target":{"type":"customer","id":"cust_1"},
 "requested_facts":["customer_active","reason_confirmed"],
 "action_id":"act_5df1…","action_hash":"c0a1…","tool":{"name":"send_voucher","version":"1"},
 "arguments":{"reason":"late_delivery"}}
```

`arguments` has only those of `send_arguments`, here not the amount. An optional one that the
caller did not give is missing.

```json
{"protocol":"facts/v2","action_hash":"c0a1…","tenant_id":"shop",
 "target":{"type":"customer","id":"cust_1"},
 "facts":{"customer_active":true,"reason_confirmed":true},
 "source_version":"1","observed_at":"2026-12-22T20:22:05.839332Z"}
```

The answer counts only if all of this is true. Otherwise the submission is `REJECTED` with
`MISSING_OR_INVALID_FACTS`, and at the recheck the action is quarantined.

- HTTP 200 within 5 seconds, without a redirect, at most 256 KiB, exactly these fields.
- `protocol`, `action_hash`, `tenant_id` and `target` are those of the request.
- `facts` has every requested fact and no other one.
- `observed_at` is not older than `max_age` and at most 5 seconds in the future.
- `source_version` is 1 to 256 characters: the version of the data, such as a row version.
  The execution gets it as `If-Match`, so that the service can refuse outdated data.
- `snapshot_hash` is optional.

`facts/v1` has neither `protocol`, `action_hash`, `tool` nor `arguments`, in both directions.

**The endpoint sees arguments before the rules have checked them.** Only their types and
bounds in the definition were compared, and with `inspect` the endpoint is not asked about a
statement that the parser refuses. An accepted statement can still change or read more than
you want. So treat every argument as hostile input, and never run a statement in a fact
endpoint. To count rows, build a query of your own, for a database user that can only read.

If the endpoint cannot be reached, the audit log only says so. The cause is in the log of the
gateway process.

## The execution endpoint: exec/v2

### The execution

A worker sends a permitted action exactly once:

```http
POST /execute HTTP/1.1
Authorization: Bearer <credential>
X-AF-Key-Id: 1f0c…
Idempotency-Key: f75c…
If-Match: 1
Content-Type: application/json

{"tenant_id":"shop","action_id":"act_5df1…","attempt_id":"att_caaa…","idempotency_key":"f75c…",
 "action_hash":"c0a1…","tool":{"name":"send_voucher","version":"1"},
 "target":{"type":"customer","id":"cust_1"},"arguments":{"amount":80,"reason":"late_delivery"},
 "actor_id":"mia"}
```

| Answer, a JSON object of at most 64 KiB | Meaning |
| --- | --- |
| 200 or 201 with `"status": "SUCCEEDED"` or `"COMPLETED"` | `SUCCEEDED` |
| 200 or 201 with `"status": "FAILED"` or `"REJECTED"`, or without a `status` and with an error: `"ok": false`, a non-empty `error` or `error_code`, or a `code` other than 0 | `FAILED`, nothing happened |
| 409 | `FAILED`, `DOWNSTREAM_VERSION_CONFLICT` |
| another 4xx, except 408 | `FAILED`, nothing happened |
| everything else: 202, 3xx, 408, 5xx, no answer in time, no or another `status`, or `SUCCEEDED` together with an error, also with `"code": 200` | `UNKNOWN` |

After `FAILED` the same action may be submitted again. So

- answer a repeated `Idempotency-Key` with the original receipt, never with an error;
- answer with an error only if nothing has happened and nothing will;
- store the effect and the receipt in one transaction.

### The query

If the result is `UNKNOWN`, a worker asks after about 30 seconds, then less and less often,
up to 10 times. A worker that does not have the bundle yet cannot ask, which does not count. The request
must not change anything.

```http
POST /query HTTP/1.1
Authorization: Bearer <query credential>
X-AF-Key-Id: 1f0c…
Content-Type: application/json

{"protocol":"exec/v2","tenant_id":"shop","action_id":"act_5df1…","attempt_id":"att_caaa…",
 "idempotency_key":"f75c…","action_hash":"c0a1…"}
```

```json
{"protocol":"exec/v2","idempotency_key":"f75c…","result":"APPLIED","detail":{"voucher":"V-1"}}
```

Only HTTP 200 with exactly these fields counts; `detail` is optional.

| `result` | Then |
| --- | --- |
| `APPLIED` | `SUCCEEDED` |
| `REJECTED` | `FAILED`: it was refused and will not happen |
| `NOT_APPLIED` | `FAILED`, but only with `verifies_credential: true` and 30 seconds after the credential has expired. Otherwise it could still arrive, and a person has to decide |
| `IN_PROGRESS`, `INDETERMINATE` or anything else | asked again |

`exec/v1` is the execution alone. A person resolves every `UNKNOWN` action then.

### The credential

The bearer token of both requests is `payload.signature`, each base64url without padding.
The payload is JSON:

```json
{"tenant_id":"shop","action_id":"act_5df1…","attempt_id":"att_caaa…","tool":"send_voucher",
 "target":{"type":"customer","id":"cust_1"},"action_hash":"c0a1…","exp":"2026-12-22T20:23:06.595942Z"}
```

The signature is HMAC-SHA256 over the encoded payload, with the secret of
`executor.secret_env` or, without that key, `ACTION_FIREWALL_CREDENTIAL_SECRET`. A query
credential also has `"purpose":"query"`, and `action-firewall/credential/query` and a zero
byte are signed in front of the payload. `scope_of` in the [example](#example) checks both.

`X-AF-Key-Id` names the secret without telling it: the first 16 hex digits of
HMAC-SHA256(secret, `action-firewall/key-id/v1`). A service that knows two secrets while one
is [replaced](operations/rotate-secrets.md) finds the right one by it. Refuse an id that you
do not know with 401, and do not try the other secret instead. Gateways before v0.6 do not
send the header, so upgrade them before the service asks for it. A service that ignores the
header works as before, but cannot tell two secrets apart.

Set `verifies_credential: true` only if the service checks `exp` in the moment it applies
the action, not when the request arrives, and if its clock and those of the gateway agree
within 30 seconds.

- The arguments are not in the credential, only their hash. Use `https` outside one host.
- Give every service a secret of its own with `executor.secret_env`. All tools without the
  key share `ACTION_FIREWALL_CREDENTIAL_SECRET`, and a service that knows it could forge
  credentials for the others.
- A tool with `secret_env` never uses the shared secret, also not to ask about an execution
  from before. So a service that is in use has to know both secrets
  [when you introduce it](operations/rotate-secrets.md#a-secret-of-its-own-for-one-tool).

## Limits

A limit adds up what somebody does in an hour or a day. It only counts. What is too much is
for the rules to say, and a rule adds the action in question itself:

```yaml
condition: usage["actor_day_amount"] + action.arguments["amount"] > 1000
```

With a limit without `sum`, which counts actions, that is `usage["actor_day_count"] + 1 > 20`.

**Who.** `actor` is the person or service in the token of the caller, not the agent.
`subject` is on whose behalf it acts; a caller without one is refused with
`subject_required`. `target` is for example one order. `tenant` is everybody together. Each
tenant and each tool counts for itself.

**When.** The window starts at the full hour or at midnight in `timezone`. It does not slide:
somebody can use the amount of a day shortly before midnight and that of the next day
shortly after. A second limit by the hour helps against that. The window is that of the
submission, also if the approval comes the next day.

**What counts.**

| The action | Its amount |
| --- | --- |
| was denied, or conflicts with another one | never counts |
| waits for approval, is quarantined, waits for or is in execution | counts (`held`) |
| `UNKNOWN` | counts (`held`), until it is resolved |
| `SUCCEEDED` | counts until the window ends (`settled`) |
| was rejected, cancelled, expired, or `FAILED` because it was refused or never sent | no longer counts (`released`) |
| was `UNKNOWN` and a person resolved it as `FAILED` | counts (`held`), because it may not be submitted again either. `NOT_APPLIED` gives the amount back |

So pending approvals use up a limit. That is intended: otherwise ten refunds could wait side
by side, each of them just within the limit, and all be approved. Actions that nobody
decides give their amount back when their `approval.ttl` ends. With a limit by `tenant` or
`target`, one caller can use it up for everybody that way. Deny amounts that are too large for
a single action, and add a limit by `actor`.

Before the execution the rules are checked again, with the sum from the submission: what
others have submitted since does not take the permit away. Submissions at the same time wait
for each other, so together they cannot pass a limit.

**If you change a limit**, its `dimension`, `window`, `sum` or `timezone` define what is
counted. With another value, it starts at zero, in the middle of the window too. The same is true
for a new name. Changing the number in the rule keeps the count. Both change the policy
version, see [below](#changing-a-tool-that-is-in-use).

**Good to know**

- In shadow mode nothing is reserved, so a limit is reached later than it would be.
- A limit by `tenant` makes all submissions of the tenant for this tool take turns.
- A limit counts what passes this gateway, nothing else. If money can also be moved elsewhere,
  let the fact endpoint report the total.

## The SQL gate

With `inspect` a real MySQL parser reads the statement before any rule. It denies what it
does not understand or what is not allowed. No rule can change that:

| Reason | Examples |
| --- | --- |
| `SQL_UNPARSEABLE` | Syntax errors, `CALL`, `/*! … */` and `/*+ … */`, text in `"double quotes"`, a backslash or `\|\|` whose meaning depends on the SQL mode, a letter such as `é` or `称` right before a backtick, more than 16 KiB |
| `SQL_MULTIPLE_STATEMENTS` | `DELETE …; DROP TABLE …` |
| `SQL_STATEMENT_NOT_ALLOWED` | Not in `allow_statements`. `SET`, `GRANT` and `EXPLAIN` cannot be allowed at all |
| `SQL_FILE_ACCESS` | `INTO OUTFILE`, `LOAD_FILE`, `DATA DIRECTORY` |
| `SQL_VARIABLE_NOT_ALLOWED` | `@x`, `@@version` |
| `SQL_FUNCTION_NOT_ALLOWED` | `SLEEP`, `RAND`, `UUID`, your own functions, also `COUNT (id)` with a space |
| `SQL_TABLE_NOT_ALLOWED` | Not in `allow_tables`, also in a subquery. Without that list: `mysql`, `sys`, `information_schema`, `performance_schema` |

Tables are compared exactly as written. With `allow_tables: [orders]`, both `shop.orders`
and `Orders` are refused. `INSERT … ON DUPLICATE KEY UPDATE` counts as `REPLACE`.

What is left the rules can ask about:

| Value | Type | |
| --- | --- | --- |
| `inspect.statement` | string | As in `allow_statements` |
| `inspect.bound_columns` | list | Columns that every row has to match by `=` or `IN` with plain values. Lower case |
| `inspect.has_where` | bool | The statement itself has a WHERE, not only a subquery |
| `inspect.where_is_constant` | bool | The WHERE is obviously always true, such as `1 = 1` |
| `inspect.has_limit` | bool | |
| `inspect.has_subquery` | bool | There is any other query in it, also a UNION or `INSERT … SELECT` |
| `inspect.locks_rows` | bool | `FOR UPDATE`, `FOR SHARE` |
| `inspect.tables`, `inspect.functions` | list | |
| `inspect.table_count` | int | Different tables |

### What it proves

`"id" in inspect.bound_columns` proves that the statement touches only rows whose `id` is
one of the values in its text. It is the rule to build on, because everything unclear is
left out:

| WHERE | `bound_columns` |
| --- | --- |
| `id = 42`, `id IN (1, 2, 3)`, `id = 42 OR id = 43`, `id = '42'` | `id` |
| `id = 42 AND status = 'open'` | `id`, `status` |
| `id = 42 OR 1 = 1`, `id = 42 OR status = 'open'` | none |
| `id > 0`, `id BETWEEN 1 AND 3`, `id = id`, `id = 40 + 2`, `id = 0` | none |
| `id = (SELECT …)`, several tables, a common table expression | none |

### What it cannot prove

- **How many rows.** The gate reads text and never asks the database. `status = 'open'`
  binds `status` and may match a million rows; `id IN (…)` can have two thousand values. Ask
  about a column with unique values, keep `max_length` of the argument small, and let the
  service that runs the statement refuse too many affected rows.
- **What a table is.** A view, a trigger or a cascading foreign key does more than the text
  says. List tables, and none whose name hides a view you do not know.
- **What a text key matches.** MySQL compares `code = 5` as numbers if `code` is a text
  column, and finds `5a` and `05` too.
- **What is read.** With `SELECT` every column of an allowed table can be read.
- **The SQL mode, the default schema and the character set** of the connection that runs it.
  Set them there. The character set has to be `utf8mb4`: with one such as `gbk` the server
  can read other names than the parser did.

It is one of two locks. The database user of the service should have no more rights than the
tool needs.

### Recommended rules

Allow by what is proven, and let a person look at the rest. Never the other way round, such
as "deny if `where_is_constant`": it finds only the obvious cases.

```yaml
  - id: rows-are-named
    condition: '"id" in inspect.bound_columns'
    decision: allow
    reason_code: ROWS_NAMED_BY_ID
  - id: rows-are-not-named
    condition: '!("id" in inspect.bound_columns)'
    decision: approve
    reason_code: ROWS_NOT_NAMED
    approval_route: tech_lead
```

- Always give `allow_tables`, and as few `allow_statements` as possible.
- If `INSERT` is allowed, add `inspect.has_subquery` to the reasons for an approval:
  `INSERT … SELECT` copies any number of rows.
- For `SELECT`, do the same with `inspect.locks_rows`.
- Send permitted SQL to a service that runs it as one statement, in a transaction, with a
  time limit and an upper bound for affected rows.

[`examples/actions/run_sql`](../examples/actions/run_sql) is a complete bundle. The
functions `sql_op`, `sql_has_where` and `sql_multi_stmt` of older policies still work, but
they only look at words. The browser demo has no parser.

## Changing a tool that is in use

The policy version covers the policy, the definition, the limits and `inspect`. An action keeps the
version it was submitted with as long as that is the same. Otherwise it is evaluated again
under the new policy before anything is sent: it goes on, is rejected, is quarantined or asks for
approval in a new round, since approvals given under the old policy do not count. If you change
the limits of the tool, permitted actions that wait end in `REJECTED` with `PERMIT_INVALIDATED` and
have to be submitted again. Comments, formatting, access, endpoints, timeouts and the two switches
under `approval` are not part of the version and can change at any time.

A stricter `approval` setting applies at once, also to actions that wait already or came
before the tool had a bundle. An approval that it would not allow no longer counts at the
recheck, and the action has to be approved again. A less strict setting helps only later
submissions and later rounds of approval.

You can replace the processes one after the other. Meanwhile each answers submissions with its own
files, but only the version that was announced last evaluates waiting actions again. That is the
version of the process that was started last. Until the last old process is gone, an approval can be
refused with `409 policy_changed`: try again later. API and workers need the same files in the end.
See [Rolling deployments](policy-releases.md#rolling-deployments).

Two admins can also change the rules without a deployment, with a check against recent actions and
a way back: [Policy releases](policy-releases.md).

If you remove a bundle, its actions cannot be checked any more. One that is approved then ends
in quarantine with `RECHECK_UNKNOWN_TOOL`, about 2 minutes after the last process that had the bundle
is gone. Nothing is sent, and it keeps holding its
idempotency slot and its amount. Reject it under *Approvals*, or bring the bundle back and
release it.

Keep `idempotency` as it is while old actions matter, or an old action looks new and can run
a second time.

## Checklist

Files

- [ ] `access` names tenants and callers. `"*"` is there only on purpose.
- [ ] Every argument has a bound: `maximum`, `enum` or `max_length`.
- [ ] `key_arguments` are what makes two requests the same, no free text.
- [ ] What must be true comes from facts, not from arguments.
- [ ] Rules allow the known good case. There is no `allow` that applies always.
- [ ] A rule with `usage` adds the action itself.
- [ ] SQL: `allow_tables` is given, `allow` depends on `bound_columns`, and the service
      connects with `utf8mb4`.
- [ ] `action-firewall bundle check` prints one `ok:` line per tool and runs in CI.

Service

- [ ] The fact endpoint compares the token, repeats `action_hash` and never runs what it is
      sent.
- [ ] A repeated `Idempotency-Key` gets the original receipt, also after a restart.
- [ ] Effect and receipt are stored in one transaction.
- [ ] An error means that nothing happened. Everything unclear is a 5xx or a timeout.
- [ ] The query endpoint only reads and accepts only query credentials.
- [ ] `action-firewall conformance` passes on a test system. It really applies the action.
- [ ] `verifies_credential` is set only if `exp` is checked when the action is applied, and
      clocks are synchronized.

Operation

- [ ] API and workers have the same bundles, secrets and settings.
- [ ] Every service has a credential secret of its own (`executor.secret_env`), and you know how to
      [replace it](operations/rotate-secrets.md).
- [ ] You tried it with `--shadow-mode` and looked at the decisions in the console.
- [ ] You tried a refusal, an approval and a lost answer (stop the service after it has
      stored the effect) and saw the state you expected.
